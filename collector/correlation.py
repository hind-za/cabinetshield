"""Corrélation : regroupe les alertes en incidents (un scénario sur un appareil).

Règles (docs/correlation.md) :
- une alerte qui a un scénario et un appareil rejoint l'incident ouvert (à examiner ou en
  cours) du même scénario sur le même appareil, s'il a été actif dans les 72 dernières heures ;
- sinon un nouvel incident est créé, sauf pour une alerte « informatif » seule (une connexion
  SSH normale ne doit pas ouvrir d'incident, mais elle complète un incident existant) ;
- une alerte « traitee » qui revient (réouverte) rejoint un nouvel incident : l'ancien reste
  clos et garde son historique (table incident_alertes).

Le score (0 à 100) est explicable : chaque point est justifié dans score_detail.
La corrélation est idempotente : relire les mêmes alertes ne change rien.
"""
import json
import logging
import math
from datetime import timedelta

from commun import base as cbase
from commun import catalogue
from commun.temps import ecrire, lire, maintenant_utc

log = logging.getLogger("cabinetshield.correlation")

FENETRE = timedelta(hours=72)
POIDS = {"informatif": 0, "faible": 8, "moyen": 20, "eleve": 40}
FACTEUR_CONFIANCE = {"elevee": 1.0, "moyenne": 0.8, "faible": 0.5}
SIDS_APPATS = {9000001, 9000002}
PLANCHER_APPAT = 85
BONUS_ETAPE, BONUS_CORROBORATION = 10, 15
LIBELLES_GRAVITE = {"informatif": "information", "faible": "faible", "moyen": "moyenne",
                    "eleve": "élevée"}


def gravite_du_score(score):
    if score >= 70:
        return "eleve"
    if score >= 40:
        return "moyen"
    if score >= 15:
        return "faible"
    return "informatif"


def calculer_score(alertes, scenario):
    """alertes : lignes (gravite, confiance, compteur, tactique, source, signature_id, titre,
    signature). Retourne (score, detail, etapes)."""
    detail = []

    # 1. Chaque alerte vaut poids(gravité) x confiance, un peu plus si elle se répète.
    #    Rendements décroissants : la 2e compte pour moitié, la 3e pour un quart, etc.
    #    Trente alertes faibles ne font donc pas un incident critique.
    valeurs = []
    for a in alertes:
        repetition = 1 + 0.125 * min(math.log2(max(a["compteur"], 1)), 4)   # au plus x1,5
        v = POIDS[a["gravite"]] * FACTEUR_CONFIANCE[a["confiance"]] * repetition
        valeurs.append((v, a))
    valeurs.sort(key=lambda x: -x[0])
    total = 0.0
    # Une même détection sur plusieurs adresses (ex. 6 partages SMB parcourus) donne une seule
    # ligne d'explication, avec la somme de ses points : l'interface reste lisible.
    lignes = {}
    for rang, (v, a) in enumerate(valeurs):
        pts = v / (2 ** rang)
        cle = a["signature_id"] or a["signature"]
        if pts < 0.5 and cle not in lignes:
            continue                     # négligeable, et pas de ligne à laquelle l'ajouter
        total += pts
        if cle in lignes:
            lignes[cle]["points"] += pts
            lignes[cle]["alertes"] += 1
            continue
        lignes[cle] = {"rang": rang, "a": a, "points": pts, "alertes": 1}
    for ligne in lignes.values():
        a, nom = ligne["a"], ligne["a"]["titre"] or ligne["a"]["signature"]
        raison = (f"Alerte principale : {nom} (gravité {LIBELLES_GRAVITE[a['gravite']]})"
                  if ligne["rang"] == 0 else f"Alerte supplémentaire : {nom}")
        if ligne["alertes"] > 1:
            raison += f" ({ligne['alertes']} appareils ou adresses)"
        elif a["compteur"] > 1:
            raison += f", vue {a['compteur']} fois"
        detail.append({"raison": raison, "points": round(ligne["points"])})

    # 2. Plusieurs étapes du même scénario : l'attaque progresse.
    attendues = catalogue.SCENARIOS[scenario]["etapes"] if scenario in catalogue.SCENARIOS else []
    vues = {a["tactique"] for a in alertes if a["tactique"]}
    etapes = [{"tactique": t, "libelle": catalogue.TACTIQUES[t][1], "observee": t in vues}
              for t in attendues]
    nb_vues = sum(e["observee"] for e in etapes)
    if nb_vues > 1:
        bonus = BONUS_ETAPE * (nb_vues - 1)
        total += bonus
        detail.append({"raison": f"{nb_vues} étapes du scénario observées sur {len(etapes)}",
                       "points": bonus})

    # 3. Réseau et endpoint voient la même chose : deux capteurs indépendants concordent.
    if {a["source"] for a in alertes} >= {"reseau", "endpoint"}:
        total += BONUS_CORROBORATION
        detail.append({"raison": "Confirmé par le réseau et par l'appareil",
                       "points": BONUS_CORROBORATION})

    score = min(100, round(total))
    if total > 100:
        # La somme des lignes doit toujours égaler le score affiché.
        detail.append({"raison": "Score plafonné à 100",
                       "points": 100 - sum(d["points"] for d in detail)})
    # 4. Un fichier appât touché est un signal presque sans faux positif.
    if any(a["signature_id"] in SIDS_APPATS for a in alertes) and score < PLANCHER_APPAT:
        detail.append({"raison": "Fichier appât touché : score porté au minimum de "
                                 f"{PLANCHER_APPAT}", "points": PLANCHER_APPAT - score})
        score = PLANCHER_APPAT
    return score, detail, etapes


def alias_appareils(conn):
    """Adresse IP -> nom de l'appareil, publié par les agents endpoint (etat_interne)."""
    return {cle[6:]: valeur for cle, valeur in conn.execute(
        "SELECT cle, valeur FROM etat_interne WHERE cle LIKE 'alias:%'")}


def _vue(a):
    return (a["id"], a["maj_le"], a["compteur"], a["statut"])


class Correlateur:
    CLE_ETAT = "correlation.maj_le"

    def __init__(self, conn):
        self.conn = conn

    def _etat(self):
        """Repère : dernière seconde traitée et alertes déjà vues dans cette seconde."""
        l = self.conn.execute("SELECT valeur FROM etat_interne WHERE cle = ?",
                              (self.CLE_ETAT,)).fetchone()
        if not l:
            return "", set()
        etat = json.loads(l[0])
        return etat["maj_le"], {tuple(x) for x in etat["vues"]}

    def cycle(self):
        """Traite les alertes modifiées depuis le dernier passage. Retourne des statistiques."""
        stats = {"alertes": 0, "incidents_crees": 0, "incidents_maj": 0}
        depuis, deja_vues = self._etat()
        # « >= » : deux mises à jour dans la même seconde ne sont jamais perdues ; on saute
        # celles déjà traitées dans cette seconde (le traitement reste de toute façon idempotent).
        alertes = self.conn.execute(
            """SELECT a.id, a.scenario, a.appareil, a.gravite, a.statut, a.derniere_vue,
                      a.maj_le, a.compteur, a.incident_id, i.statut AS statut_incident
               FROM alerts a LEFT JOIN incidents i ON i.id = a.incident_id
               WHERE a.maj_le >= ? AND a.scenario IS NOT NULL AND a.appareil IS NOT NULL
               ORDER BY a.maj_le, a.id""", (depuis,)).fetchall()
        # L'empreinte inclut compteur et statut : une alerte modifiée deux fois dans la même
        # seconde est bien retraitée.
        alertes = [a for a in alertes if _vue(a) not in deja_vues]
        if not alertes:
            return stats
        a_recalculer = set()
        alias = alias_appareils(self.conn)
        with self.conn:
            for a in alertes:
                stats["alertes"] += 1
                appareil = alias.get(a["appareil"], a["appareil"])
                if a["incident_id"] is not None and (a["statut_incident"] != "traitee"
                                                     or a["statut"] == "traitee"):
                    a_recalculer.add(a["incident_id"])
                    continue
                incident = self._incident_ouvert(a["scenario"], appareil, a["derniere_vue"])
                if incident is None:
                    if a["gravite"] == "informatif":
                        continue
                    incident = self._creer(a, appareil)
                    stats["incidents_crees"] += 1
                self.conn.execute("UPDATE alerts SET incident_id = ? WHERE id = ?",
                                  (incident, a["id"]))
                self.conn.execute("INSERT OR IGNORE INTO incident_alertes VALUES (?, ?, ?)",
                                  (incident, a["id"], maintenant_utc()))
                a_recalculer.add(incident)
            for incident in a_recalculer:
                self.recalculer(incident)
            stats["incidents_maj"] = len(a_recalculer)
            dernier = max(a["maj_le"] for a in alertes)
            vues = [_vue(a) for a in alertes if a["maj_le"] == dernier]
            if dernier == depuis:
                vues += list(deja_vues)
            self.conn.execute("INSERT OR REPLACE INTO etat_interne VALUES (?, ?)",
                              (self.CLE_ETAT, json.dumps({"maj_le": dernier, "vues": vues})))
        return stats

    def _incident_ouvert(self, scenario, appareil, derniere_vue):
        limite = ecrire(lire(derniere_vue) - FENETRE)
        l = self.conn.execute(
            """SELECT id FROM incidents WHERE scenario = ? AND appareil = ?
               AND statut != 'traitee' AND derniere_vue >= ? ORDER BY id DESC LIMIT 1""",
            (scenario, appareil, limite)).fetchone()
        return l[0] if l else None

    def _creer(self, a, appareil):
        libelle = catalogue.SCENARIOS.get(a["scenario"], {}).get("libelle", a["scenario"])
        maintenant = maintenant_utc()
        cur = self.conn.execute(
            """INSERT INTO incidents (scenario, appareil, titre, gravite, premiere_vue,
                                      derniere_vue, maj_le)
               VALUES (?, ?, ?, 'informatif', ?, ?, ?)""",
            (a["scenario"], appareil, f"{libelle} : {appareil}",
             a["derniere_vue"], a["derniere_vue"], maintenant))
        cbase.journaliser(self.conn, "incident_cree", None,
                          f"incident {cur.lastrowid} ({a['scenario']}, {appareil}) "
                          f"ouvert par l'alerte {a['id']}")
        return cur.lastrowid

    def recalculer(self, incident_id):
        """Score, étapes, dates et compteur d'un incident, à partir de ses alertes actuelles."""
        inc = self.conn.execute("SELECT scenario FROM incidents WHERE id = ?",
                                (incident_id,)).fetchone()
        alertes = self.conn.execute(
            """SELECT a.gravite, a.confiance, a.compteur, a.tactique, a.source, a.signature_id,
                      a.titre, a.signature, a.premiere_vue, a.derniere_vue
               FROM incident_alertes ia JOIN alerts a ON a.id = ia.alerte_id
               WHERE ia.incident_id = ?""", (incident_id,)).fetchall()
        if inc is None or not alertes:
            return
        score, detail, etapes = calculer_score(alertes, inc["scenario"])
        self.conn.execute(
            """UPDATE incidents SET score = ?, gravite = ?, score_detail = ?, etapes = ?,
                   nb_alertes = ?, premiere_vue = ?, derniere_vue = ?, maj_le = ?
               WHERE id = ?""",
            (score, gravite_du_score(score), json.dumps(detail, ensure_ascii=False),
             json.dumps(etapes, ensure_ascii=False), len(alertes),
             min(a["premiere_vue"] for a in alertes), max(a["derniere_vue"] for a in alertes),
             maintenant_utc(), incident_id))
