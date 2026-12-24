"""Journal d'audit inviolable et migration du schéma (commun/journal.py, commun/base.py)."""
import json
import shutil
import sqlite3
import os
import sys
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
os.environ["CS_CLE_JOURNAL"] = ""   # isolation : jamais la clé de la machine (mode sans_cle)

from commun import base as cbase  # noqa: E402
from commun import journal  # noqa: E402

CLE = (b"cle-de-test-0123456789abcdef-0123456789", "hmac")

# Schéma de la version 1 (semaine 3), pour tester la migration d'une base existante.
SCHEMA_V1 = """
PRAGMA journal_mode = WAL;
CREATE TABLE schema_meta (version INTEGER NOT NULL, applied_at TEXT NOT NULL);
INSERT INTO schema_meta VALUES (1, '2026-11-01T00:00:00Z');
CREATE TABLE alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, cle_dedup TEXT NOT NULL UNIQUE,
    premiere_vue TEXT NOT NULL, derniere_vue TEXT NOT NULL,
    compteur INTEGER NOT NULL DEFAULT 1 CHECK (compteur >= 1), signature TEXT NOT NULL,
    signature_id INTEGER, categorie TEXT, proto TEXT, src_ip TEXT, src_port INTEGER,
    dest_ip TEXT, dest_port INTEGER,
    gravite_suricata INTEGER CHECK (gravite_suricata BETWEEN 1 AND 3),
    gravite TEXT NOT NULL CHECK (gravite IN ('informatif','faible','moyen','eleve')),
    confiance TEXT NOT NULL CHECK (confiance IN ('faible','moyenne','elevee')),
    explication TEXT NOT NULL, action_recommandee TEXT NOT NULL,
    statut TEXT NOT NULL DEFAULT 'a_examiner'
           CHECK (statut IN ('a_examiner','en_cours','traitee')),
    maj_le TEXT NOT NULL);
CREATE INDEX idx_alerts_derniere_vue ON alerts (derniere_vue);
CREATE TABLE collector_state (id INTEGER PRIMARY KEY CHECK (id = 1), fichier_inode INTEGER,
    offset_octets INTEGER NOT NULL DEFAULT 0, dernier_cycle TEXT, dernier_evenement TEXT,
    erreurs_lecture INTEGER NOT NULL DEFAULT 0, derniere_erreur TEXT);
INSERT INTO collector_state (id) VALUES (1);
CREATE TABLE admin_log (id INTEGER PRIMARY KEY AUTOINCREMENT, horodatage TEXT NOT NULL,
    action TEXT NOT NULL, alerte_id INTEGER, detail TEXT);
INSERT INTO alerts (cle_dedup, premiere_vue, derniere_vue, signature, signature_id, src_ip,
    dest_ip, dest_port, gravite, confiance, explication, action_recommandee, maj_le)
VALUES ('1000003|192.168.1.30|203.0.113.50|4444', '2026-11-02T10:00:00Z',
    '2026-11-02T10:00:00Z', 'CABINETSHIELD TEST Connexion sortante suspecte', 1000003,
    '192.168.1.30', '203.0.113.50', 4444, 'eleve', 'elevee', 'x', 'y', '2026-11-02T10:00:00Z');
INSERT INTO admin_log (horodatage, action, alerte_id, detail)
VALUES ('2026-11-02T11:00:00Z', 'changement_statut', 1, 'a_examiner -> traitee');
"""


class BaseJournal(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp())
        self.db = self.dossier / "j.db"
        self.ancres = self.dossier / "ancres.log"
        self.conn = cbase.ouvrir(self.db, "test", cle=CLE)

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.dossier, ignore_errors=True)

    def ecrire(self, n=3):
        for i in range(n):
            journal.ecrire(self.conn, "test", "action", i, f"détail {i}")
        self.conn.commit()

    def verifier(self, cle=CLE):
        return journal.verifier(self.conn, cle[0], cle[1], self.ancres)

    def falsifier(self, sql, params=()):
        """Ce que ferait un attaquant avec un accès direct à la base : il retire d'abord les
        déclencheurs qui protègent la table."""
        self.conn.execute("DROP TRIGGER admin_log_ajout_seul_maj")
        self.conn.execute("DROP TRIGGER admin_log_ajout_seul_sup")
        self.conn.execute(sql, params)
        self.conn.commit()


class TestChainage(BaseJournal):
    def test_journal_intact(self):
        self.ecrire(5)
        r = self.verifier()
        self.assertEqual((r["integre"], r["lignes"], r["mode"]), (True, 5, "hmac"))

    def test_journal_vide_intact(self):
        self.assertTrue(self.verifier()["integre"])

    def test_chaque_ligne_pointe_la_precedente(self):
        self.ecrire(3)
        lignes = self.conn.execute("SELECT empreinte_prec, empreinte FROM admin_log ORDER BY id"
                                   ).fetchall()
        self.assertEqual(lignes[0][0], journal.GENESE)
        self.assertEqual(lignes[1][0], lignes[0][1])
        self.assertEqual(lignes[2][0], lignes[1][1])

    def test_declencheurs_interdisent_modification_et_suppression(self):
        self.ecrire(2)
        with self.assertRaises(sqlite3.DatabaseError):
            self.conn.execute("UPDATE admin_log SET detail = 'x' WHERE id = 1")
        with self.assertRaises(sqlite3.DatabaseError):
            self.conn.execute("DELETE FROM admin_log WHERE id = 1")

    def test_modification_detectee(self):
        self.ecrire(3)
        self.falsifier("UPDATE admin_log SET detail = 'traitee -> a_examiner' WHERE id = 2")
        r = self.verifier()
        self.assertEqual((r["integre"], r["rupture"]), (False, 2))
        self.assertIn("modifié", r["raison"])

    def test_suppression_detectee(self):
        self.ecrire(3)
        self.falsifier("DELETE FROM admin_log WHERE id = 2")
        r = self.verifier()
        self.assertEqual((r["integre"], r["rupture"]), (False, 3))
        self.assertIn("rompue", r["raison"])

    def test_mauvaise_cle_detectee(self):
        self.ecrire(2)
        r = self.verifier(cle=(b"une-autre-cle-de-32-caracteres-minimum!!", "hmac"))
        self.assertEqual((r["integre"], r["rupture"]), (False, 1))

    def test_faussaire_sans_la_cle_detecte(self):
        """Il réécrit une ligne ET recalcule toute la chaîne, mais avec sa propre clé."""
        self.ecrire(3)
        autre = b"cle-du-faussaire-qui-n-a-pas-la-vraie!!"
        self.falsifier("UPDATE admin_log SET detail = 'rien' WHERE id = 2")
        prec = journal.GENESE
        for l in self.conn.execute("SELECT id, horodatage, acteur, action, alerte_id, detail "
                                   "FROM admin_log ORDER BY id").fetchall():
            e = journal.calculer(autre, prec, *l[1:])
            self.conn.execute("UPDATE admin_log SET empreinte_prec = ?, empreinte = ? "
                              "WHERE id = ?", (prec, e, l[0]))
            prec = e
        self.conn.commit()
        self.assertFalse(self.verifier()["integre"])

    def test_troncature_detectee_par_les_ancres(self):
        self.ecrire(3)
        journal.ancrer(self.conn, self.ancres)
        self.falsifier("DELETE FROM admin_log WHERE id = 3")      # la fin disparaît
        r = self.verifier()
        self.assertFalse(r["integre"])
        self.assertIn("tronqué", r["raison"])

    def test_chaine_recalculee_sans_cle_detectee_par_les_ancres(self):
        """Mode sans clé : un faussaire peut tout recalculer, mais pas réécrire les ancres."""
        self.conn.close()
        cle_pub = (journal._CLE_PUBLIQUE, "sans_cle")
        self.conn = cbase.ouvrir(self.dossier / "s.db", "test", cle=cle_pub)
        self.ecrire(3)
        journal.ancrer(self.conn, self.ancres)
        self.falsifier("UPDATE admin_log SET detail = 'rien' WHERE id = 2")
        prec = journal.GENESE
        for l in self.conn.execute("SELECT id, horodatage, acteur, action, alerte_id, detail "
                                   "FROM admin_log ORDER BY id").fetchall():
            e = journal.calculer(cle_pub[0], prec, *l[1:])
            self.conn.execute("UPDATE admin_log SET empreinte_prec = ?, empreinte = ? "
                              "WHERE id = ?", (prec, e, l[0]))
            prec = e
        self.conn.commit()
        r = self.verifier(cle=cle_pub)
        self.assertFalse(r["integre"])
        self.assertIn("recalculée", r["raison"])

    def test_ancrer_n_ecrit_pas_deux_fois_la_meme_ancre(self):
        self.ecrire(1)
        self.assertIsNotNone(journal.ancrer(self.conn, self.ancres))
        self.assertIsNone(journal.ancrer(self.conn, self.ancres))
        self.ecrire(1)
        self.assertIsNotNone(journal.ancrer(self.conn, self.ancres))
        self.assertEqual(len(self.ancres.read_text().splitlines()), 2)
        self.assertEqual(self.verifier()["ancres_verifiees"], 2)

    def test_deux_processus_ecrivent_sans_casser_la_chaine(self):
        autre = cbase.ouvrir(self.db, "autre", cle=CLE)
        for i in range(20):
            c = self.conn if i % 2 else autre
            journal.ecrire(c, c.cs_acteur, "action", i)
            c.commit()
        autre.close()
        r = self.verifier()
        self.assertEqual((r["integre"], r["lignes"]), (True, 20))

    @unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0, "Linux, hors root")
    def test_cle_illisible_bloque_avec_un_message_clair(self):
        f = self.dossier / "cle"
        f.write_text("x" * 40)
        f.chmod(0)
        with self.assertRaisesRegex(PermissionError, "CS_CLE_JOURNAL="):
            journal.charger_cle(f)

    def test_variable_vide_force_le_mode_sans_cle(self):
        os.environ["CS_CLE_JOURNAL"] = ""
        self.assertEqual(journal.charger_cle()[1], "sans_cle")

    def test_cle_trop_courte_refusee(self):
        f = self.dossier / "cle"
        f.write_text("courte")
        with self.assertRaises(ValueError):
            journal.charger_cle(f)


class TestConservation(BaseJournal):
    """Durée de conservation du journal : le début part, la chaîne reste vérifiable."""
    LIMITE = "2025-01-01T00:00:00Z"

    def preparer(self):
        for i in range(5):
            journal.ecrire(self.conn, "test", "ancienne", i, f"ancienne {i}",
                           horodatage=f"2020-01-0{i + 1}T00:00:00Z")
        self.conn.commit()
        journal.ancrer(self.conn, self.ancres)            # ancre sur la ligne 5 (purgée)
        self.ecrire(3)
        journal.ancrer(self.conn, self.ancres)            # ancre sur la ligne 8 (gardée)

    def purger(self, **options):
        return journal.purger_avant(self.conn, CLE[0], CLE[1], self.LIMITE,
                                    chemin_ancres=self.ancres, **options)

    def test_purge_garde_la_chaine_verifiable(self):
        self.preparer()
        bilan = self.purger()
        self.assertEqual((bilan["lignes_supprimees"], bilan["jusqu_a"]), (5, 5))
        r = self.verifier()
        self.assertTrue(r["integre"], r)
        self.assertEqual((r["lignes"], r["point_de_reprise"]), (4, 5))   # 3 + ligne de purge
        self.assertEqual((r["ancres_verifiees"], r["ancres_anterieures"]), (1, 1))
        derniere = self.conn.execute("SELECT action, detail FROM admin_log ORDER BY id DESC "
                                     "LIMIT 1").fetchone()
        self.assertEqual(derniere[0], "purge_journal")
        self.assertIn("5 ligne(s)", derniere[1])

    def test_deuxieme_purge_et_simulation(self):
        self.preparer()
        self.assertEqual(self.purger(simulation=True)["lignes_supprimees"], 5)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM admin_log").fetchone()[0], 8)
        self.purger()
        self.assertEqual(self.purger()["lignes_supprimees"], 0)       # rien de plus ancien
        self.assertTrue(self.verifier()["integre"])

    def test_debut_supprime_a_la_main_avec_faux_point_de_reprise(self):
        self.ecrire(5)
        e2 = self.conn.execute("SELECT empreinte FROM admin_log WHERE id = 2").fetchone()[0]
        self.falsifier("DELETE FROM admin_log WHERE id <= 2")
        self.conn.execute("INSERT INTO etat_interne VALUES (?, ?)",
                          (journal.CLE_REPRISE, json.dumps({"id": 2, "empreinte": e2})))
        self.conn.commit()
        r = self.verifier()
        self.assertFalse(r["integre"])
        self.assertIn("sans purge enregistrée", r["raison"])

    def test_point_de_reprise_efface_detecte(self):
        self.preparer()
        self.purger()
        self.conn.execute("DELETE FROM etat_interne WHERE cle = ?", (journal.CLE_REPRISE,))
        self.conn.commit()
        r = self.verifier()
        self.assertFalse(r["integre"])
        self.assertIn("rompue", r["raison"])

    def test_purge_refusee_si_journal_falsifie(self):
        self.preparer()
        self.falsifier("UPDATE admin_log SET detail = 'rien' WHERE id = 3")
        with self.assertRaises(ValueError):
            self.purger()
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM admin_log").fetchone()[0], 8)

    def test_declencheur_retabli_apres_purge(self):
        self.preparer()
        self.purger()
        with self.assertRaises(sqlite3.DatabaseError):
            self.conn.execute("DELETE FROM admin_log")


class TestMigration(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp())
        self.db = self.dossier / "v1.db"
        conn = sqlite3.connect(self.db)
        conn.executescript(SCHEMA_V1)
        conn.close()

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def test_migration_v1_vers_v2_sans_perte(self):
        conn = cbase.ouvrir(self.db, "collecteur", cle=CLE)
        self.assertEqual(conn.execute("SELECT MAX(version) FROM schema_meta").fetchone()[0], 2)
        a = conn.execute("SELECT * FROM alerts").fetchone()
        self.assertEqual((a["signature_id"], a["source"], a["incident_id"]), (1000003, "reseau", None))
        log = conn.execute("SELECT action, acteur FROM admin_log ORDER BY id").fetchall()
        self.assertEqual([tuple(l) for l in log],
                         [("changement_statut", None), ("migration_schema", "migration")])
        r = journal.verifier(conn, CLE[0], CLE[1])
        self.assertEqual((r["integre"], r["lignes"]), (True, 2))
        tables = {t[0] for t in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"incidents", "incident_alertes", "capteurs", "fim_reference",
                         "etat_interne"} <= tables)
        conn.close()

    def test_migration_idempotente(self):
        cbase.ouvrir(self.db, "collecteur", cle=CLE).close()
        conn = cbase.ouvrir(self.db, "collecteur", cle=CLE)
        n = conn.execute("SELECT COUNT(*) FROM admin_log WHERE action = 'migration_schema'"
                         ).fetchone()[0]
        self.assertEqual(n, 1)
        conn.close()


if __name__ == "__main__":
    unittest.main()
