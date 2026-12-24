"""Surveillance de l'intégrité des fichiers : appâts, dossiers patients, système, clés SSH.

Deux mécanismes complémentaires :
- inotify (temps réel) : le noyau prévient l'agent à chaque écriture, suppression ou
  renommage. Un fichier appât modifié est signalé en moins d'une seconde ;
- contrôle complet (au démarrage puis toutes les N minutes) : chaque fichier est comparé à
  sa référence (taille, date, inode, puis SHA-256 si besoin). Il rattrape ce qui s'est passé
  pendant que l'agent était arrêté, et sert seul si inotify est indisponible.

Les dossiers patients sont vivants (le cabinet y enregistre des fichiers toute la journée) :
une modification isolée n'est pas une alerte. Ce qui alerte, c'est le comportement d'un
rançongiciel : rythme anormal, contenu devenu aléatoire, nom de rançon, fichier appât touché.

Protection des données : avec masquer_noms_patients (par défaut), la table fim_reference ne
contient aucun chemin de fichier patient en clair, seulement un HMAC (integrite.cle_reference).
"""
import json
import logging
import os
import stat
import time
from collections import deque
from datetime import datetime, timezone

from commun.temps import maintenant_utc

from . import alertes, integrite
from . import inotify as ino
from .config import fichiers_cles_ssh

log = logging.getLogger("cabinetshield.endpoint.fichiers")

ECRIT, CREE, SUPPRIME, DEPLACE_DEPUIS, DEPLACE_VERS, ATTRIBUTS, OUVERT = (
    "ecrit", "cree", "supprime", "deplace_depuis", "deplace_vers", "attributs", "ouvert")
IGNORES = ("__pycache__",)


def _horodatage(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dans(chemin, racine):
    return chemin == racine or chemin.startswith(racine.rstrip(os.sep) + os.sep)


class Fenetre:
    """Compte les fichiers différents touchés dans une fenêtre glissante."""

    def __init__(self, seuil, duree):
        self.seuil, self.duree = seuil, duree
        self.vus = {}            # chemin -> instant
        self.ordre = deque()

    def ajouter(self, t, chemin):
        """Retourne la liste des fichiers si le seuil est atteint (et repart de zéro)."""
        self.vus[chemin] = t
        self.ordre.append((t, chemin))
        while self.ordre and self.ordre[0][0] < t - self.duree:
            t0, c = self.ordre.popleft()
            if self.vus.get(c) == t0:
                del self.vus[c]
        if len(self.vus) >= self.seuil:
            fichiers = list(self.vus)
            self.vus.clear()
            self.ordre.clear()
            return fichiers
        return None


class SurveillanceFichiers:
    def __init__(self, conn, config, cle, attribution=None):
        self.conn, self.config, self.cle = conn, config, cle
        self.attribution = attribution          # endpoint.auditd.Attribution ou None
        g = config["general"]
        self.appareil = g["appareil"]
        self.patients = config["patients"]["dossiers"]
        self.appats = set(config["appats"]["fichiers"])
        self.systeme = config["systeme"]["chemins"]
        self.cron = config["systeme"]["motifs_cron"]
        self.cles = set(fichiers_cles_ssh(config))
        p = config["patients"]
        self.modifs = Fenetre(p["seuil_modifications"], p["fenetre_secondes"])
        self.suppressions = Fenetre(p["seuil_suppressions"], p["fenetre_secondes"])
        self.taille_max = p["taille_max_empreinte_mo"] * 1024 * 1024
        self.alertes = []                      # alertes en attente d'écriture par l'agent
        self._propres_ouvertures = {}          # lectures faites par l'agent lui-même
        self.inotify = None
        self.mode = "scrutation"
        self.inaccessibles = {}
        self.dernier_scan = 0.0
        self.rescanner = False
        self._erreurs_scan = 0

    # ------------------------------------------------------------------ démarrage
    def demarrer(self):
        try:
            self.inotify = ino.Inotify()
            self.mode = "inotify"
        except ino.InotifyIndisponible as e:
            log.warning("%s : passage en mode scrutation", e)
        if self.inotify:
            self._poser_surveillances()
        self._convertir_references()
        premiere = {g for g in ("patients", "appats", "systeme", "cles_ssh")
                    if not self.conn.execute("SELECT 1 FROM fim_reference WHERE groupe = ? "
                                             "LIMIT 1", (g,)).fetchone()}
        self.scan_complet(silencieux=premiere)
        if premiere:
            n = self.conn.execute("SELECT COUNT(*) FROM fim_reference").fetchone()[0]
            from commun.base import journaliser
            journaliser(self.conn, "reference_integrite_creee", None,
                        f"groupes {', '.join(sorted(premiere))} : {n} fichier(s) de référence")
        log.info("surveillance des fichiers : mode %s, %d dossier(s) surveillé(s)",
                 self.mode, self.inotify.nombre() if self.inotify else 0)

    def _surveiller(self, dossier, masque):
        try:
            self.inotify.surveiller(dossier, masque)
        except OSError as e:
            self.inaccessibles[dossier] = e.strerror or str(e)

    def _surveiller_arbre(self, racine, masque):
        if not os.path.isdir(racine):
            self.inaccessibles[racine] = "dossier absent"
            return
        for dossier, sous, _ in os.walk(racine, onerror=lambda e: self.inaccessibles
                                        .__setitem__(e.filename, e.strerror)):
            sous[:] = [s for s in sous if s not in IGNORES]
            m = masque | (ino.IN_OPEN if any(os.path.dirname(a) == dossier for a in self.appats)
                          else 0)
            self._surveiller(dossier, m)

    def _poser_surveillances(self):
        for d in self.patients:
            self._surveiller_arbre(d, ino.MASQUE_ECRITURE)
        for a in self.appats:                  # appâts hors des dossiers patients
            parent = os.path.dirname(a)
            if not any(_dans(a, d) for d in self.patients) and os.path.isdir(parent):
                self._surveiller(parent, ino.MASQUE_ECRITURE | ino.IN_OPEN)
        for c in self.systeme:
            if os.path.isdir(c):
                self._surveiller_arbre(c, ino.MASQUE_ECRITURE)
            elif os.path.isdir(os.path.dirname(c)):
                self._surveiller(os.path.dirname(c), ino.MASQUE_ECRITURE)
        for k in self.cles:
            if os.path.isdir(os.path.dirname(k)):
                self._surveiller(os.path.dirname(k), ino.MASQUE_ECRITURE)

    def _masquer(self):
        return bool(self.config["general"]["masquer_noms_patients"])

    def _cle(self, chemin, groupe):
        """Clé de fim_reference : HMAC du chemin pour un fichier patient, chemin sinon."""
        if groupe == "patients" and self._masquer() and not chemin.startswith("h:"):
            return integrite.cle_reference(chemin, self.cle)
        return chemin

    def _convertir_references(self):
        """Références écrites avant le masquage (chemins en clair) : converties en HMAC.

        Si le masquage est désactivé, les références masquées sont oubliées : les fichiers
        seront de nouveau référencés au prochain contrôle (sans alerte de suppression).
        """
        with self.conn:
            if self._masquer():
                clairs = [r[0] for r in self.conn.execute(
                    "SELECT chemin FROM fim_reference WHERE groupe = 'patients' "
                    "AND chemin NOT LIKE 'h:%'")]
                for c in clairs:
                    self.conn.execute("UPDATE OR REPLACE fim_reference SET chemin = ? "
                                      "WHERE chemin = ?", (self._cle(c, "patients"), c))
                n = len(clairs)
            else:
                n = self.conn.execute("DELETE FROM fim_reference WHERE chemin LIKE 'h:%'"
                                      ).rowcount
            if n:
                from commun.base import journaliser
                journaliser(self.conn, "reference_integrite_convertie", None,
                            f"{n} référence(s) de fichiers patients "
                            + ("masquée(s)" if self._masquer() else "oubliée(s)"))

    # ------------------------------------------------------------------ classement
    def groupe(self, chemin):
        if chemin in self.appats:
            return "appats"
        if any(_dans(chemin, d) for d in self.patients):
            return "patients"
        if chemin in self.cles or (os.path.basename(chemin) == "authorized_keys"
                                   and os.path.basename(os.path.dirname(chemin)) == ".ssh"):
            return "cles_ssh"
        if any(_dans(chemin, s) for s in self.systeme):
            return None if any(p in IGNORES for p in chemin.split(os.sep)) else "systeme"
        return None

    def objet(self, chemin, groupe):
        if groupe == "patients" and self._masquer():
            return integrite.masquer(chemin, self.patients, self.cle)
        return chemin

    # ------------------------------------------------------------------ boucle
    def cycle(self, delai):
        """Attend au plus delai secondes les événements, les traite. Retourne le nombre traité."""
        n = 0
        if self.inotify:
            evenements = self.inotify.lire(delai)
            n = len(evenements)
            if self.attribution:
                self.attribution.lire()        # qui a fait les changements que l'on va traiter
            self._traiter_inotify(evenements)
            intervalle = self.config["general"]["scan_complet_minutes"] * 60
        else:
            time.sleep(delai)
            if self.attribution:
                self.attribution.lire()
            for a in self.appats:              # les appâts sont contrôlés à chaque passage
                self._controler(a, "appats", time.time())
            intervalle = 30
        if self.rescanner or time.monotonic() - self.dernier_scan >= intervalle:
            self.scan_complet()
        return n

    def _traiter_inotify(self, evenements):
        maintenant = time.time()
        # Un appât écrit ou supprimé dans le même lot : l'ouverture qui précède n'est pas
        # une alerte de plus.
        appats_touches = {c for c, m, _ in evenements
                          if c in self.appats and m & ~(ino.IN_OPEN | ino.IN_ISDIR)}
        # Renommages : MOVED_FROM et MOVED_TO portent le même « cookie ». On relie ainsi
        # suivi.txt -> suivi.txt.locked, pour comparer le nouveau contenu à l'original.
        destinations = {k: c for c, m, k in evenements
                        if c and m & ino.IN_MOVED_TO and not m & ino.IN_ISDIR}
        origines = {k for c, m, k in evenements
                    if c and m & ino.IN_MOVED_FROM and k in destinations}
        for chemin, masque, cookie in evenements:
            if chemin is None:                  # file d'attente du noyau débordée
                log.warning("file inotify saturée : contrôle complet programmé")
                self.rescanner = True
                continue
            if masque & ino.IN_ISDIR:
                if masque & (ino.IN_CREATE | ino.IN_MOVED_TO) and self.groupe(chemin):
                    self._nouveau_dossier(chemin, maintenant)
                continue
            if masque & ino.IN_MOVED_FROM and cookie in origines:
                self._renomme(chemin, destinations[cookie], maintenant)
                continue
            if masque & ino.IN_MOVED_TO and cookie in origines:
                continue                          # déjà traité avec son MOVED_FROM
            g = self.groupe(chemin)
            if g is None:
                continue
            if masque & ino.IN_OPEN:
                if g == "appats" and chemin not in appats_touches:
                    self._ouverture_appat(chemin, maintenant)
                continue
            if masque & ino.IN_DELETE or masque & ino.IN_DELETE_SELF:
                self._disparu(chemin, g, SUPPRIME, maintenant)
            elif masque & (ino.IN_MOVED_FROM | ino.IN_MOVE_SELF):
                self._disparu(chemin, g, DEPLACE_DEPUIS, maintenant)
            elif masque & (ino.IN_CLOSE_WRITE | ino.IN_MOVED_TO | ino.IN_ATTRIB | ino.IN_CREATE):
                nature = (DEPLACE_VERS if masque & ino.IN_MOVED_TO
                          else CREE if masque & ino.IN_CREATE else ECRIT)
                if masque & ino.IN_CREATE and not masque & ino.IN_CLOSE_WRITE \
                        and not os.path.islink(chemin):
                    # fichier créé : on attend sa fermeture, sauf pour le nom (rançon).
                    # Un lien symbolique n'est jamais « fermé » : il est contrôlé tout de suite
                    # (ex. « systemctl enable » d'un service malveillant).
                    if g == "patients":
                        self._nom_suspect(chemin, maintenant)
                    continue
                self._controler(chemin, g, maintenant, nature)

    def _renomme(self, ancien, nouveau, t):
        g_ancien, g_nouveau = self.groupe(ancien), self.groupe(nouveau)
        if g_ancien in (None, "appats", "systeme", "cles_ssh") or g_nouveau != "patients":
            # Sorti du périmètre, appât renommé, fichier système : disparition + apparition
            if g_ancien:
                self._disparu(ancien, g_ancien, DEPLACE_DEPUIS, t)
            if g_nouveau:
                self._controler(nouveau, g_nouveau, t, DEPLACE_VERS)
            return
        # Dossier patient -> dossier patient : la référence suit le fichier, sauf si la
        # destination existait déjà (enregistrement « atomique » : on compare à l'original).
        ref_ancien = self._reference(ancien, "patients")
        self.conn.execute("DELETE FROM fim_reference WHERE chemin = ?",
                          (self._cle(ancien, "patients"),))
        if ref_ancien is not None and self._reference(nouveau, "patients") is None:
            self.conn.execute(
                """INSERT INTO fim_reference (chemin, groupe, sha256, taille, mtime_ns, inode,
                       mode, uid, entropie, maj_le) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (self._cle(nouveau, "patients"), ref_ancien["groupe"], ref_ancien["sha256"], ref_ancien["taille"],
                 ref_ancien["mtime_ns"], ref_ancien["inode"], ref_ancien["mode"],
                 ref_ancien["uid"], ref_ancien["entropie"], ref_ancien["maj_le"]))
        self._nom_suspect(nouveau, t)
        self._controler(nouveau, "patients", t, DEPLACE_VERS)

    def _nouveau_dossier(self, dossier, t):
        if self.inotify:
            self._surveiller_arbre(dossier, ino.MASQUE_ECRITURE)
        for racine, sous, fichiers in os.walk(dossier):
            for f in fichiers:
                c = os.path.join(racine, f)
                g = self.groupe(c)
                if g:
                    self._controler(c, g, t, CREE)

    # ------------------------------------------------------------------ contrôle complet
    def scan_complet(self, silencieux=False):
        """Compare tous les fichiers surveillés à leur référence.

        silencieux : première référence d'un groupe, aucune alerte (sauf pour les groupes
        qui avaient déjà une référence).
        """
        debut = time.monotonic()
        self.rescanner = False
        self._erreurs_scan = 0
        self.cles = set(fichiers_cles_ssh(self.config))
        presents = {}
        for d in self.patients:
            self._lister(d, "patients", presents)
        for a in self.appats:
            presents[a] = "appats"
        for s in self.systeme:
            self._lister(s, "systeme", presents)
        for k in self.cles:
            presents[k] = "cles_ssh"
        silencieux = silencieux or set()
        connus = {r[0]: r[1] for r in self.conn.execute("SELECT chemin, groupe FROM fim_reference")}
        cles_presentes = set()
        for chemin, g in presents.items():
            if not os.path.lexists(chemin):
                continue
            cle = self._cle(chemin, g)
            cles_presentes.add(cle)
            try:
                mtime = os.lstat(chemin).st_mtime
            except OSError:
                mtime = time.time()
            self._controler(chemin, g, mtime, CREE if cle not in connus else ECRIT,
                            silencieux=g in silencieux)
        for cle, g in connus.items():
            if cle in cles_presentes:
                continue
            if cle.startswith("h:"):
                # Chemin inconnu (masqué) : on ne peut pas vérifier qu'il a vraiment disparu.
                # Si un dossier patient était illisible pendant ce contrôle, on s'abstient
                # plutôt que d'annoncer une suppression massive qui n'a pas eu lieu.
                if self._erreurs_scan:
                    continue
            elif cle in presents and os.path.lexists(cle):
                continue
            self._disparu(cle, g, SUPPRIME, time.time(), silencieux=g in silencieux)
        self.dernier_scan = time.monotonic()
        self.duree_dernier_scan = round(self.dernier_scan - debut, 3)
        self.nb_fichiers = len(presents)

    def _lister(self, racine, groupe, presents):
        if os.path.isfile(racine) or os.path.islink(racine):
            presents[racine] = groupe
            return
        if not os.path.isdir(racine):
            if groupe == "patients":
                self.inaccessibles[racine] = "dossier absent"
            return
        def erreur(e):
            self.inaccessibles[e.filename] = e.strerror
            if groupe == "patients":
                self._erreurs_scan += 1
        for dossier, sous, fichiers in os.walk(racine, onerror=erreur):
            sous[:] = [s for s in sous if s not in IGNORES]
            for f in fichiers:
                c = os.path.join(dossier, f)
                if f.endswith(".pyc"):
                    continue
                presents[c] = "appats" if c in self.appats else groupe

    # ------------------------------------------------------------------ référence
    def _reference(self, chemin, groupe):
        return self.conn.execute("SELECT * FROM fim_reference WHERE chemin = ?",
                                 (self._cle(chemin, groupe),)).fetchone()

    def _enregistrer_reference(self, chemin, groupe, st, sha, ent):
        self.conn.execute(
            """INSERT OR REPLACE INTO fim_reference
               (chemin, groupe, sha256, taille, mtime_ns, inode, mode, uid, entropie, maj_le)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (self._cle(chemin, groupe), groupe, sha, st.st_size, st.st_mtime_ns, st.st_ino, st.st_mode, st.st_uid,
             ent, maintenant_utc()))

    def _marquer_propre_lecture(self, chemin):
        if chemin in self.appats:
            self._propres_ouvertures[chemin] = self._propres_ouvertures.get(chemin, 0) + 1

    def _empreinte(self, chemin, st):
        if stat.S_ISLNK(st.st_mode):
            import hashlib
            return hashlib.sha256(("lien:" + os.readlink(chemin)).encode()).hexdigest(), None
        if not stat.S_ISREG(st.st_mode):
            return None, None
        try:
            sha, ent, _partielle = integrite.empreinte(
                chemin, self.taille_max, avant_ouverture=self._marquer_propre_lecture)
            self.inaccessibles.pop(chemin, None)
            return sha, ent
        except PermissionError as e:
            # ex. /etc/shadow sans droits suffisants : on se contente de taille, date, inode
            self.inaccessibles[chemin] = e.strerror
            if chemin in self.appats:
                self._propres_ouvertures[chemin] -= 1
            return None, None
        except OSError as e:
            self.inaccessibles[chemin] = e.strerror or str(e)
            return None, None

    # ------------------------------------------------------------------ analyse
    def _controler(self, chemin, g, t, nature=ECRIT, silencieux=False):
        """Un fichier a (peut-être) changé : on le compare à sa référence."""
        try:
            st = os.lstat(chemin)
        except OSError:
            return
        ref = self._reference(chemin, g)
        if ref and (ref["taille"], ref["mtime_ns"], ref["inode"], ref["mode"]) == \
                (st.st_size, st.st_mtime_ns, st.st_ino, st.st_mode):
            return                                  # rien n'a changé
        sha, ent = self._empreinte(chemin, st)
        contenu_change = ref is None or sha is None or ref["sha256"] is None or \
            ref["sha256"] != sha
        self._enregistrer_reference(chemin, g, st, sha, ent)
        if g == "cles_ssh" and contenu_change:
            self._cles_modifiees(chemin, t, silencieux)
            return
        if silencieux or not contenu_change:
            return
        if g == "appats":
            if ref is not None:                     # appât (re)créé : nouvelle référence
                self._alerte(9000001, chemin, t, {
                    "sha256_avant": ref["sha256"], "sha256_apres": sha,
                    "entropie_avant": ref["entropie"], "entropie_apres": ent,
                    "taille_avant": ref["taille"], "taille_apres": st.st_size})
        elif g == "patients":
            self._patient_modifie(chemin, ref, st, ent, t, nature)
        elif g == "systeme":
            sid = 9000018 if any(_dans(chemin, c) for c in self.cron) else 9000007
            self._alerte(sid, chemin, t, {"nature": nature if ref else CREE,
                                          "sha256_avant": ref["sha256"] if ref else None,
                                          "sha256_apres": sha})

    def _patient_modifie(self, chemin, ref, st, ent, t, nature):
        p = self.config["patients"]
        if nature in (CREE, DEPLACE_VERS):
            self._nom_suspect(chemin, t)
        # Seuls les fichiers qui existaient déjà comptent : importer une étude DICOM de
        # 300 images crée 300 fichiers en une minute sans rien d'anormal.
        touches = self.modifs.ajouter(t, chemin) if ref is not None else None
        if touches:
            self._alerte(9000004, os.path.commonpath(touches), t, {
                "fichiers": len(touches), "fenetre_secondes": p["fenetre_secondes"],
                "exemples": [self.objet(c, "patients") for c in sorted(touches)[:5]]},
                groupe="patients_dossier")
        ext = os.path.splitext(chemin)[1].lower()
        if (ent is not None and ref is not None and ref["entropie"] is not None
                and ext not in p["extensions_compressees"]
                and ent >= p["seuil_entropie"] and ent - ref["entropie"] >= p["hausse_entropie"]):
            self._alerte(9000005, self._racine(chemin), t, {
                "dernier_fichier": self.objet(chemin, "patients"),
                "entropie_avant": ref["entropie"], "entropie_apres": ent},
                groupe="patients_dossier")
        if not self._heure_ouverture(t):
            self._alerte(9000019, os.path.dirname(chemin), t,
                         {"heure_locale": time.strftime("%H:%M", time.localtime(t))},
                         groupe="patients_dossier")

    def _nom_suspect(self, chemin, t):
        motif = integrite.ressemble_rancon(os.path.basename(chemin))
        if motif:
            # L'extension est conservée par le masquage : on la garde aussi dans les détails.
            # Une seule alerte par dossier surveillé (le compteur dit combien de fichiers) :
            # 300 fichiers chiffrés ne doivent pas faire 300 lignes dans l'interface.
            self._alerte(9000006, self._racine(chemin), t, {
                "type": motif[0], "dernier_fichier": self.objet(chemin, "patients"),
                "indice": motif[1] if motif[0] == "extension" else "nom de note de rançon"},
                groupe="patients_dossier")

    def _disparu(self, chemin, g, nature, t, silencieux=False):
        ref = self._reference(chemin, g)
        if ref is None:
            return
        masque = chemin.startswith("h:")          # référence masquée, vrai chemin inconnu
        if not masque and os.path.lexists(chemin) and nature != SUPPRIME:
            return
        self.conn.execute("DELETE FROM fim_reference WHERE chemin = ?", (self._cle(chemin, g),))
        if silencieux:
            return
        if g == "appats":
            self._alerte(9000002, chemin, t, {"nature": nature, "sha256_avant": ref["sha256"]})
        elif g == "patients":
            # Supprimé ou sorti des dossiers patients (les renommages internes sont suivis
            # par _renomme et ne passent pas ici).
            fen, sid = self.suppressions.ajouter(t, chemin), 9000009
            if fen:
                # Les suppressions vues au contrôle complet n'ont qu'un HMAC (masque) :
                # l'alerte porte alors sur le premier dossier patient surveillé.
                clairs = sorted(c for c in fen if not c.startswith("h:"))
                lieu = os.path.commonpath(clairs) if clairs else self.patients[0]
                self._alerte(sid, lieu, t, {
                    "fichiers": len(fen),
                    "fenetre_secondes": self.config["patients"]["fenetre_secondes"],
                    "exemples": [self.objet(c, "patients") for c in clairs[:5]]},
                    groupe="patients_dossier")
        elif g == "systeme":
            sid = 9000018 if any(_dans(chemin, c) for c in self.cron) else 9000007
            self._alerte(sid, chemin, t, {"nature": nature, "sha256_avant": ref["sha256"]})
        elif g == "cles_ssh":
            self.conn.execute("DELETE FROM etat_interne WHERE cle = ?", (f"cles_ssh:{chemin}",))

    def _ouverture_appat(self, chemin, t):
        if self._propres_ouvertures.get(chemin, 0) > 0:
            self._propres_ouvertures[chemin] -= 1   # c'est l'agent qui a lu le fichier
            return
        if self.config["appats"]["alerter_ouverture"]:
            self._alerte(9000003, chemin, t, {})

    def _cles_modifiees(self, chemin, t, silencieux=False):
        """Compare les clés autorisées à celles déjà connues ; chaque nouvelle clé alerte."""
        cle_etat = f"cles_ssh:{chemin}"
        l = self.conn.execute("SELECT valeur FROM etat_interne WHERE cle = ?",
                              (cle_etat,)).fetchone()
        avant = json.loads(l[0]) if l else {}
        try:
            apres = integrite.cles_ssh(chemin)
        except OSError as e:
            self.inaccessibles[chemin] = e.strerror or str(e)
            return
        self.conn.execute("INSERT OR REPLACE INTO etat_interne VALUES (?, ?)",
                          (cle_etat, json.dumps(apres, ensure_ascii=False)))
        if silencieux:
            return
        for fp, commentaire in apres.items():
            if fp not in avant:
                self._alerte(9000008, f"{chemin} {fp}", t,
                             {"fichier": chemin, "empreinte": fp, "commentaire": commentaire})

    # ------------------------------------------------------------------ utilitaires
    def _racine(self, chemin):
        return next((d for d in self.patients if _dans(chemin, d)), os.path.dirname(chemin))

    def _heure_ouverture(self, t):
        g = self.config["general"]
        lt = time.localtime(t)
        debut, fin = g["ouverture"]
        return lt.tm_wday + 1 in g["jours_ouverture"] and debut <= lt.tm_hour * 60 + lt.tm_min < fin

    def _alerte(self, sid, chemin, t, details, groupe=None):
        g = groupe or self.groupe(chemin) or "systeme"
        objet = (self.objet(chemin, "patients") if g in ("patients", "patients_dossier")
                 else chemin)
        if self.attribution and g != "patients_dossier":
            qui = self.attribution.qui(chemin, t)
            if qui:
                details = {**details, **qui}
        self.alertes.append(alertes.construire(sid, self.appareil, objet, _horodatage(t),
                                               details))

    def etat(self):
        return {"mode": self.mode,
                "dossiers_surveilles": self.inotify.nombre() if self.inotify else 0,
                "fichiers_reference": getattr(self, "nb_fichiers", 0),
                "appats": len(self.appats),
                "duree_dernier_controle_s": getattr(self, "duree_dernier_scan", None),
                "inaccessibles": dict(list(self.inaccessibles.items())[:10])}
