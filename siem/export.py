"""Export des alertes et des incidents vers un SIEM, au format CEF sur syslog.

CEF (Common Event Format) est compris par la plupart des SIEM : Kaspersky KUMA, Splunk,
Microsoft Sentinel, Wazuh, QRadar, ArcSight… Chaque message est une ligne syslog RFC 5424 :

    <PRI>1 2026-12-17T10:00:00Z cabinet-accueil cabinetshield - alerte - CEF:0|CabinetShield|...

Garanties :
- **Lecture seule** : la base est ouverte en mode « ro » ; l'export ne peut rien y modifier.
- **Au moins une fois** : la position n'avance qu'après un envoi réussi (TCP, TLS). Un SIEM
  injoignable ne fait rien perdre : tout part au retour du SIEM. En UDP, l'envoi n'est jamais
  confirmé (limite du protocole) : préférer TCP ou TLS.
- **Pas d'injection** : aucun retour à la ligne ne sort brut d'un champ (titre d'alerte
  contrôlé par un attaquant, par exemple) : un message = une ligne, quoi qu'il contienne.
"""
import json
import logging
import os
import socket
import sqlite3
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

log = logging.getLogger("cabinetshield.siem")

VERSION = "2.0"
TAILLE_LOT = 500               # messages au plus par passage (mémoire et débit bornés)
TAILLE_MAX_CHAMP = 1000        # un champ très long est tronqué, jamais le message entier

# Gravité CabinetShield -> gravité CEF (0-10) et gravité syslog (RFC 5424)
CEF_GRAVITE = {"informatif": 1, "faible": 3, "moyen": 5, "eleve": 8}
SYSLOG_GRAVITE = {"informatif": 6, "faible": 5, "moyen": 4, "eleve": 3}
FACILITE = 20                  # local4 : facilité réservée aux usages locaux


# ---------------------------------------------------------------------- format CEF
def _ech_entete(v):
    """En-tête CEF : on échappe \\ et |, on supprime les retours à la ligne."""
    v = "" if v is None else str(v)
    v = v.replace("\\", "\\\\").replace("|", "\\|")
    return " ".join(v.split("\n")).replace("\r", " ")[:TAILLE_MAX_CHAMP]


def _ech_extension(v):
    """Extension CEF : on échappe \\ et =, les retours à la ligne deviennent \\n (littéral)."""
    v = "" if v is None else str(v)[:TAILLE_MAX_CHAMP]
    return (v.replace("\\", "\\\\").replace("=", "\\=")
             .replace("\r\n", "\\n").replace("\n", "\\n").replace("\r", "\\n"))


def _ms(date_iso):
    """« 2026-12-17T10:00:00Z » -> millisecondes depuis 1970 (champ rt de CEF)."""
    try:
        d = datetime.strptime(date_iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        return int(d.timestamp() * 1000)
    except (TypeError, ValueError):
        return None


def cef(classe, nom, gravite_cef, extensions):
    """Une ligne CEF. extensions : liste de (clé, valeur) ; les valeurs vides sont omises."""
    ext = " ".join(f"{k}={_ech_extension(v)}" for k, v in extensions
                   if v is not None and v != "")
    return "|".join(["CEF:0", "CabinetShield", "CabinetShield", VERSION,
                     _ech_entete(classe), _ech_entete(nom), str(int(gravite_cef))]) + "|" + ext


def cef_alerte(a):
    endpoint = a["source"] == "endpoint"
    ext = [("rt", _ms(a["derniere_vue"])),
           ("externalId", f"alerte-{a['id']}"),
           ("cnt", a["compteur"]),
           ("dvchost", a["appareil"]),
           ("cat", a["scenario"] or a["categorie"]),
           ("act", a["statut"]),
           ("msg", a["explication"]),
           ("cs1Label", "mitre"), ("cs1", a["mitre_id"]),
           ("cs2Label", "tactique"), ("cs2", a["tactique"]),
           ("cs3Label", "source"), ("cs3", a["source"]),
           ("cs4Label", "incident"), ("cs4", a["incident_id"]),
           ("cs5Label", "confiance"), ("cs5", a["confiance"])]
    if endpoint:
        # L'objet est déjà masqué pour les fichiers patients (loi 09-08) : on l'exporte tel quel.
        ext.append(("fname", a["objet"]))
    else:
        ext += [("src", a["src_ip"]), ("dst", a["dest_ip"]), ("dpt", a["dest_port"]),
                ("proto", a["proto"])]
    return cef(a["signature_id"] or "inconnu", a["titre"] or a["signature"],
               CEF_GRAVITE.get(a["gravite"], 5), ext)


def cef_incident(i):
    detail = []
    try:
        detail = [f"{l['raison']} ({l['points']:+d})" for l in json.loads(i["score_detail"])]
    except (TypeError, ValueError, KeyError):
        pass
    return cef(f"incident-{i['scenario']}", i["titre"], min(10, round(i["score"] / 10)), [
        ("rt", _ms(i["maj_le"])),
        ("externalId", f"incident-{i['id']}"),
        ("dvchost", i["appareil"]),
        ("cat", i["scenario"]),
        ("act", i["statut"]),
        ("cnt", i["nb_alertes"]),
        ("cn1Label", "score"), ("cn1", i["score"]),
        ("cs1Label", "gravite"), ("cs1", i["gravite"]),
        ("cs2Label", "detail_score"), ("cs2", " ; ".join(detail)),
        ("start", _ms(i["premiere_vue"])), ("end", _ms(i["derniere_vue"])),
    ])


def syslog(message_cef, gravite, type_message, hote, horodatage):
    pri = FACILITE * 8 + SYSLOG_GRAVITE.get(gravite, 4)
    hote = (hote or "-").replace(" ", "_")[:255]
    return f"<{pri}>1 {horodatage or '-'} {hote} cabinetshield - {type_message} - {message_cef}"


# ---------------------------------------------------------------------- transport
class Destination:
    """udp://hote:514, tcp://hote:514 ou tls://hote:6514 (certificat du SIEM vérifié)."""

    def __init__(self, url, ca=None, delai=5.0):
        u = urlsplit(url)
        if u.scheme not in ("udp", "tcp", "tls") or not u.hostname:
            raise ValueError(f"destination SIEM invalide : {url!r} "
                             "(attendu udp://hote:514, tcp://hote:514 ou tls://hote:6514)")
        self.protocole, self.hote = u.scheme, u.hostname
        self.port = u.port or (6514 if u.scheme == "tls" else 514)
        self.ca, self.delai, self.sock = ca, delai, None

    def __str__(self):
        return f"{self.protocole}://{self.hote}:{self.port}"

    def _connecter(self):
        if self.protocole == "udp":
            famille = socket.getaddrinfo(self.hote, self.port, type=socket.SOCK_DGRAM)[0]
            self.sock = socket.socket(famille[0], socket.SOCK_DGRAM)
            self.sock.connect(famille[4])
            return
        s = socket.create_connection((self.hote, self.port), timeout=self.delai)
        if self.protocole == "tls":
            ctx = ssl.create_default_context(cafile=self.ca)   # vérifie certificat et nom
            s = ctx.wrap_socket(s, server_hostname=self.hote)
        self.sock = s

    def envoyer(self, lignes):
        """Envoie toutes les lignes ou lève OSError (rien n'est alors considéré comme envoyé)."""
        if self.sock is None:
            self._connecter()
        try:
            if self.protocole == "udp":
                for l in lignes:
                    self.sock.send(l.encode("utf-8")[:65000])
            else:
                # Trame « une ligne par message » (RFC 6587, non transparente) : sûre, car
                # aucun champ ne contient de retour à la ligne brut.
                self.sock.sendall("".join(l + "\n" for l in lignes).encode("utf-8"))
        except OSError:
            self.fermer()
            raise

    def fermer(self):
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None


# ---------------------------------------------------------------------- export
class Export:
    def __init__(self, chemin_db, destination, chemin_position, depuis_debut=False, hote=None):
        self.chemin_db = str(chemin_db)
        self.destination = destination
        self.chemin_position = Path(chemin_position)
        self.hote = hote or socket.gethostname()
        self.position = self._lire_position(depuis_debut)
        if not self.chemin_position.exists():
            # Écrite tout de suite : après un redémarrage, on reprend ici (rien n'est perdu).
            self._ecrire_position()
        self._erreur_signalee = None

    # Position : pour chaque table, la dernière date maj_le envoyée et les id déjà envoyés à
    # cette même seconde (les dates sont à la seconde : sans eux, on renverrait ou on perdrait).
    def _lire_position(self, depuis_debut):
        try:
            return json.loads(self.chemin_position.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            pass
        position = {t: {"maj": "", "ids": []} for t in ("alerts", "incidents")}
        if depuis_debut:
            return position
        # L'historique = tout ce qui est déjà dans la base : on se place juste après.
        log.info("première exécution : seules les nouveautés seront exportées "
                 "(--depuis-debut pour envoyer aussi l'historique)")
        conn = self._base()
        try:
            for table in position:
                (fin,) = conn.execute(f"SELECT MAX(maj_le) FROM {table}").fetchone()  # table fixe
                if fin:
                    ids = [r[0] for r in conn.execute(
                        f"SELECT id FROM {table} WHERE maj_le = ?", (fin,))]
                    position[table] = {"maj": fin, "ids": ids}
        finally:
            conn.close()
        return position

    def _ecrire_position(self):
        tmp = self.chemin_position.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.position), encoding="utf-8")
        os.replace(tmp, self.chemin_position)      # remplacement atomique

    def _base(self):
        uri = "file:" + Path(self.chemin_db).resolve().as_posix() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def _nouveautes(self, conn, table):
        p = self.position[table]
        lignes = conn.execute(
            f"SELECT * FROM {table} WHERE maj_le >= ? ORDER BY maj_le, id LIMIT ?",  # table fixe
            (p["maj"], TAILLE_LOT + len(p["ids"]))).fetchall()
        deja = set(p["ids"])
        return [r for r in lignes if not (r["maj_le"] == p["maj"] and r["id"] in deja)][:TAILLE_LOT]

    def _avancer(self, table, lignes):
        p = self.position[table]
        for r in lignes:
            if r["maj_le"] != p["maj"]:
                p["maj"], p["ids"] = r["maj_le"], []
            p["ids"].append(r["id"])

    def cycle(self):
        """Un passage. Retourne le nombre de messages envoyés (0 si le SIEM est injoignable)."""
        conn = self._base()
        try:
            alertes = self._nouveautes(conn, "alerts")
            incidents = self._nouveautes(conn, "incidents")
        finally:
            conn.close()
        messages = [syslog(cef_alerte(a), a["gravite"], "alerte", self.hote, a["maj_le"])
                    for a in alertes]
        messages += [syslog(cef_incident(i), i["gravite"], "incident", self.hote, i["maj_le"])
                     for i in incidents]
        if not messages:
            return 0
        try:
            self.destination.envoyer(messages)
        except OSError as e:
            texte = f"SIEM {self.destination} injoignable : {e} (nouvel essai au prochain passage)"
            if texte != self._erreur_signalee:          # pas de bruit à chaque passage
                log.warning(texte)
                self._erreur_signalee = texte
            return 0
        if self._erreur_signalee:
            log.info("SIEM %s de nouveau joignable", self.destination)
            self._erreur_signalee = None
        self._avancer("alerts", alertes)
        self._avancer("incidents", incidents)
        self._ecrire_position()
        return len(messages)

    def message_de_test(self):
        """Un événement de test, pour vérifier la configuration côté SIEM."""
        maintenant = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        m = cef("test", "CabinetShield : test de connexion au SIEM", 1,
                [("rt", _ms(maintenant)), ("msg", "Message de test, aucune action requise")])
        self.destination.envoyer([syslog(m, "informatif", "test", self.hote, maintenant)])

    def boucle(self, intervalle, arret):
        log.info("export vers %s (toutes les %s s)", self.destination, intervalle)
        while not arret.is_set():
            try:
                n = self.cycle()
                if n:
                    log.info("%d message(s) envoyé(s)", n)
            except sqlite3.Error as e:          # base momentanément verrouillée, etc.
                log.warning("lecture de la base : %s", e)
            arret.wait(intervalle if not self._erreur_signalee else min(60, intervalle * 6))
        self.destination.fermer()
