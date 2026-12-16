"""Ouverture de la base SQLite commune, migration de schéma et journal d'audit.

Tous les processus (collecteur, agent endpoint, API, outils) ouvrent la base par ouvrir() :
même schéma, même migration, même fonction de chaînage du journal.
"""
import sqlite3
from pathlib import Path

from . import journal

RACINE = Path(__file__).resolve().parent.parent
SCHEMA = RACINE / "docs" / "schema.sql"
VERSION = 2

# Colonnes ajoutées en version 2 sur des tables qui existaient en version 1.
# ALTER TABLE doit passer AVANT le script de schéma (ses index utilisent ces colonnes).
_AJOUTS_V2 = {
    "alerts": [
        "source TEXT NOT NULL DEFAULT 'reseau' CHECK (source IN ('reseau','endpoint'))",
        "titre TEXT", "appareil TEXT", "objet TEXT", "details TEXT", "mitre_id TEXT",
        "tactique TEXT", "scenario TEXT",
        "incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL",
    ],
    "collector_state": ["derniere_erreur_le TEXT"],
    "admin_log": ["acteur TEXT", "empreinte_prec TEXT", "empreinte TEXT"],
}


class Connexion(sqlite3.Connection):
    """Connexion qui garde l'acteur et la clé du journal (cs_acteur, cs_cle, cs_mode_journal)."""


def _colonnes(conn, table):
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}  # noms fixes ci-dessus


def _migrer(conn):
    """Version 1 -> 2, sans perte. Retourne True si une migration a eu lieu."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "alerts" not in tables or "source" in _colonnes(conn, "alerts"):
        return False
    with conn:
        for table, colonnes in _AJOUTS_V2.items():
            existantes = _colonnes(conn, table)
            for definition in colonnes:
                if definition.split()[0] not in existantes:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {definition}")
    return True


def ouvrir(chemin_db, acteur, cle=None, chemin_schema=None, creer=True):
    """Ouvre (et crée ou migre si besoin) la base. Retourne une connexion prête.

    acteur : nom écrit dans admin_log (api, collecteur, endpoint, outils).
    cle : (octets, mode) de journal.charger_cle() ; chargée automatiquement si absente.
    creer : False pour l'API, qui ne crée ni ne migre jamais le schéma.
    """
    cle_octets, mode = cle or journal.charger_cle()
    chemin_db = Path(chemin_db)
    if creer:
        chemin_db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(chemin_db), timeout=10, factory=Connexion)
    conn.row_factory = sqlite3.Row
    journal.installer(conn, cle_octets)
    conn.cs_acteur, conn.cs_mode_journal, conn.cs_cle = acteur, mode, cle_octets
    if creer:
        migree = _migrer(conn)
        conn.executescript(Path(chemin_schema or SCHEMA).read_text(encoding="utf-8"))
        with conn:
            scellees = journal.sceller_anciennes(conn, cle_octets)
            if migree:
                journal.ecrire(conn, "migration", "migration_schema",
                               detail=f"version 1 -> 2 ; {scellees} ligne(s) du journal scellée(s)")
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def journaliser(conn, action, alerte_id=None, detail=None):
    """Raccourci : ligne de journal au nom de l'acteur de la connexion (sans commit)."""
    journal.ecrire(conn, conn.cs_acteur, action, alerte_id, detail)
