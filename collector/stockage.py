"""Accès SQLite du collecteur et de l'agent endpoint (requêtes toujours paramétrées)."""
from commun import base as cbase
from commun.temps import maintenant_utc

# Décision proposée dans docs/gravites.md, à valider à deux :
# une alerte « traitee » qui revient repasse à « a_examiner » (et c'est tracé dans admin_log).
REOUVRIR_SI_TRAITEE = True

# Champs facultatifs d'une alerte (version 2 du schéma) et leur valeur par défaut.
CHAMPS_V2 = {"source": "reseau", "titre": None, "appareil": None, "objet": None,
             "details": None, "mitre_id": None, "tactique": None, "scenario": None}
CHAMPS_RESEAU = ("signature_id", "categorie", "proto", "src_ip", "src_port", "dest_ip",
                 "dest_port", "gravite_suricata")


class Base:
    def __init__(self, chemin_db, chemin_schema=None, acteur="collecteur", cle=None):
        self.conn = cbase.ouvrir(chemin_db, acteur, cle=cle, chemin_schema=chemin_schema)

    def fermer(self):
        self.conn.close()

    # --- état du collecteur (une seule ligne, id = 1) -------------------
    def lire_etat(self):
        return self.conn.execute("SELECT * FROM collector_state WHERE id = 1").fetchone()

    def ecrire_etat(self, *, inode, offset, dernier_evenement, nb_erreurs, derniere_erreur):
        """Met à jour la position de lecture et la santé. À appeler dans la transaction."""
        maintenant = maintenant_utc()
        self.conn.execute(
            """UPDATE collector_state SET
                   fichier_inode = ?, offset_octets = ?, dernier_cycle = ?,
                   dernier_evenement = COALESCE(?, dernier_evenement),
                   erreurs_lecture = erreurs_lecture + ?,
                   derniere_erreur = COALESCE(?, derniere_erreur),
                   derniere_erreur_le = CASE WHEN ? > 0 THEN ? ELSE derniere_erreur_le END
               WHERE id = 1""",
            (inode, offset, maintenant, dernier_evenement, nb_erreurs, derniere_erreur,
             nb_erreurs, maintenant),
        )

    def signaler_erreur(self, message):
        """Erreur hors lecture de lignes (ex. fichier introuvable) : incrémente le compteur."""
        maintenant = maintenant_utc()
        self.conn.execute(
            """UPDATE collector_state SET dernier_cycle = ?,
                   erreurs_lecture = erreurs_lecture + 1, derniere_erreur = ?,
                   derniere_erreur_le = ?
               WHERE id = 1""",
            (maintenant, message, maintenant),
        )
        self.conn.commit()

    def signal_de_vie(self):
        self.conn.execute(
            "UPDATE collector_state SET dernier_cycle = ? WHERE id = 1", (maintenant_utc(),)
        )
        self.conn.commit()

    # --- alertes ---------------------------------------------------------
    def enregistrer_alerte(self, a):
        return enregistrer_alerte(self.conn, a)


def enregistrer_alerte(conn, a):
    """Insère ou incrémente (déduplication). Retourne 'creee', 'incrementee' ou 'reouverte'.

    a : dictionnaire produit par collector/normaliser.py (réseau) ou endpoint/alertes.py.
    Ne fait pas de commit : l'appelant groupe les alertes et son état dans une transaction.
    """
    a = {**CHAMPS_V2, **dict.fromkeys(CHAMPS_RESEAU), **a}
    maintenant = maintenant_utc()
    ligne = conn.execute(
        "SELECT id, statut FROM alerts WHERE cle_dedup = ?", (a["cle_dedup"],)
    ).fetchone()

    if ligne is None:
        conn.execute(
            """INSERT INTO alerts
               (cle_dedup, premiere_vue, derniere_vue, compteur, signature, signature_id,
                categorie, proto, src_ip, src_port, dest_ip, dest_port, gravite_suricata,
                gravite, confiance, explication, action_recommandee, statut, maj_le,
                source, titre, appareil, objet, details, mitre_id, tactique, scenario)
               VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'a_examiner', ?,
                       ?, ?, ?, ?, ?, ?, ?, ?)""",
            (a["cle_dedup"], a["horodatage"], a["horodatage"], a["signature"],
             a["signature_id"], a["categorie"], a["proto"], a["src_ip"], a["src_port"],
             a["dest_ip"], a["dest_port"], a["gravite_suricata"], a["gravite"],
             a["confiance"], a["explication"], a["action_recommandee"], maintenant,
             a["source"], a["titre"], a["appareil"], a["objet"], a["details"], a["mitre_id"],
             a["tactique"], a["scenario"]),
        )
        return "creee"

    reouverte = REOUVRIR_SI_TRAITEE and ligne["statut"] == "traitee"
    # derniere_vue ne recule jamais (événements relus dans le désordre)
    conn.execute(
        """UPDATE alerts SET compteur = compteur + 1,
               derniere_vue = MAX(derniere_vue, ?), src_port = ?, maj_le = ?,
               details = COALESCE(?, details),
               statut = CASE WHEN ? THEN 'a_examiner' ELSE statut END
           WHERE id = ?""",
        (a["horodatage"], a["src_port"], maintenant, a["details"], 1 if reouverte else 0,
         ligne["id"]),
    )
    if reouverte:
        cbase.journaliser(conn, "reouverture_alerte", ligne["id"],
                          "alerte traitee revenue : statut remis a a_examiner")
        return "reouverte"
    return "incrementee"
