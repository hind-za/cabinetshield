"""Corrélation des alertes en incidents et score de risque (collector/correlation.py)."""
import json
import shutil
import os
import sys
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
os.environ["CS_CLE_JOURNAL"] = ""   # isolation : jamais la clé de la machine (mode sans_cle)

from collector import stockage  # noqa: E402
from collector.correlation import Correlateur, calculer_score, gravite_du_score  # noqa: E402
from collector.normaliser import normaliser  # noqa: E402
from commun import base as cbase  # noqa: E402
from commun import journal  # noqa: E402
from endpoint import alertes as ep  # noqa: E402

CLE = (b"cle-de-test-0123456789abcdef-0123456789", "hmac")
POSTE, INTERNET = "192.168.1.20", "198.51.100.7"


def reseau(sid, src, dest, port, ts="2026-12-16T10:00:00+00:00", categorie="Misc", sev=2):
    return normaliser({"timestamp": ts, "event_type": "alert", "src_ip": src, "src_port": 40000,
                       "dest_ip": dest, "dest_port": port, "proto": "TCP",
                       "alert": {"signature_id": sid, "signature": f"sig {sid}",
                                 "category": categorie, "severity": sev}})[1]


class BaseCorrelation(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp())
        self.conn = cbase.ouvrir(self.dossier / "c.db", "collecteur", cle=CLE)
        self.correlateur = Correlateur(self.conn)

    def tearDown(self):
        self.conn.close()
        shutil.rmtree(self.dossier, ignore_errors=True)

    def ajouter(self, *alertes):
        for a in alertes:
            stockage.enregistrer_alerte(self.conn, a)
        self.conn.commit()
        return self.correlateur.cycle()

    def incidents(self):
        return [dict(r) for r in self.conn.execute("SELECT * FROM incidents ORDER BY id")]


class TestRegroupement(BaseCorrelation):
    def test_alertes_du_meme_scenario_sur_le_meme_appareil_forment_un_incident(self):
        stats = self.ajouter(reseau(1000013, INTERNET, POSTE, 3389),   # RDP depuis Internet
                             reseau(1000014, INTERNET, POSTE, 3389))   # force brute RDP
        self.assertEqual(stats["incidents_crees"], 1)
        [i] = self.incidents()
        self.assertEqual((i["scenario"], i["appareil"], i["nb_alertes"]),
                         ("acces_distant", POSTE, 2))
        etapes = {e["tactique"]: e["observee"] for e in json.loads(i["etapes"])}
        self.assertTrue(etapes["acces_initial"] and etapes["acces_identifiants"])
        self.assertFalse(etapes["persistance"])

    def test_appareils_differents_incidents_differents(self):
        self.ajouter(reseau(1000013, INTERNET, POSTE, 3389),
                     reseau(1000013, INTERNET, "192.168.1.21", 3389))
        self.assertEqual(len(self.incidents()), 2)

    def test_alerte_informative_seule_ne_cree_pas_d_incident(self):
        self.ajouter(reseau(1000001, POSTE, "192.168.1.10", None))   # ping
        self.assertEqual(self.incidents(), [])

    def test_alerte_informative_complete_un_incident_existant(self):
        self.ajouter(ep.construire(9000010, "cabinet-pc", INTERNET, "2026-12-16T10:00:00Z"))
        self.ajouter(ep.construire(9000015, "cabinet-pc", f"root@{INTERNET}",
                                   "2026-12-16T10:01:00Z"))
        [i] = self.incidents()
        self.assertEqual(i["nb_alertes"], 2)

    def test_regle_inconnue_rattachee_par_sa_categorie(self):
        self.ajouter(reseau(2100001, "192.168.1.66", POSTE, 80,
                            categorie="Attempted Reconnaissance"))
        [i] = self.incidents()
        self.assertEqual((i["scenario"], i["appareil"]), ("reconnaissance", "192.168.1.66"))

    def test_regle_sans_scenario_ignoree(self):
        self.ajouter(reseau(2100002, POSTE, "203.0.113.1", 80, categorie="Inconnue"))
        self.assertEqual(self.incidents(), [])

    def test_idempotence(self):
        self.ajouter(reseau(1000013, INTERNET, POSTE, 3389))
        avant = self.incidents()
        self.assertEqual(self.correlateur.cycle()["alertes"], 0)
        self.assertEqual(self.incidents()[0]["score"], avant[0]["score"])

    def test_repetition_augmente_le_score(self):
        self.ajouter(reseau(1000016, INTERNET, POSTE, 22))
        s1 = self.incidents()[0]["score"]
        for _ in range(8):
            self.ajouter(reseau(1000016, INTERNET, POSTE, 22))
        [i] = self.incidents()
        self.assertGreater(i["score"], s1)
        self.assertEqual(i["nb_alertes"], 1)            # toujours la même alerte (dédupliquée)

    def test_alerte_reouverte_ouvre_un_nouvel_incident(self):
        self.ajouter(reseau(1000013, INTERNET, POSTE, 3389))
        self.conn.execute("UPDATE incidents SET statut = 'traitee'")
        self.conn.execute("UPDATE alerts SET statut = 'traitee'")
        self.conn.commit()
        self.correlateur.cycle()
        self.ajouter(reseau(1000013, INTERNET, POSTE, 3389, ts="2026-12-17T10:00:00+00:00"))
        incidents = self.incidents()
        self.assertEqual([i["statut"] for i in incidents], ["traitee", "a_examiner"])
        hist = self.conn.execute("SELECT COUNT(*) FROM incident_alertes").fetchone()[0]
        self.assertEqual(hist, 2)                       # l'ancien incident garde son historique

    def test_fenetre_de_72_heures(self):
        self.ajouter(reseau(1000013, INTERNET, POSTE, 3389, ts="2026-12-01T10:00:00+00:00"))
        self.ajouter(reseau(1000014, INTERNET, POSTE, 3389, ts="2026-12-16T10:00:00+00:00"))
        self.assertEqual(len(self.incidents()), 2)

    def test_creation_journalisee_et_chaine_intacte(self):
        self.ajouter(reseau(1000013, INTERNET, POSTE, 3389))
        actions = [r[0] for r in self.conn.execute("SELECT action FROM admin_log")]
        self.assertEqual(actions, ["incident_cree"])
        self.assertTrue(journal.verifier(self.conn, CLE[0], CLE[1])["integre"])


class TestScore(BaseCorrelation):
    def test_fichier_appat_porte_le_score_a_85(self):
        self.ajouter(ep.construire(9000003, "cabinet-pc", "/srv/appat", "2026-12-16T10:00:00Z"))
        self.assertLess(self.incidents()[0]["score"], 85)
        self.ajouter(ep.construire(9000001, "cabinet-pc", "/srv/appat2", "2026-12-16T10:00:05Z"))
        i = [x for x in self.incidents() if x["scenario"] == "ransomware"][0]
        self.assertGreaterEqual(i["score"], 85)
        self.assertEqual(i["gravite"], "eleve")
        raisons = [d["raison"] for d in json.loads(i["score_detail"])]
        self.assertTrue(any("appât" in r for r in raisons))

    def test_corroboration_reseau_et_appareil(self):
        """L'agent publie ses adresses : l'alerte réseau sur son IP rejoint son incident."""
        self.conn.execute("INSERT INTO etat_interne VALUES ('alias:192.168.1.20', 'cabinet-pc')")
        self.ajouter(reseau(1000016, INTERNET, POSTE, 22),                  # vu par Suricata
                     ep.construire(9000011, "cabinet-pc", f"root@{INTERNET}",
                                   "2026-12-16T10:00:30Z"))                 # vu par l'agent
        [i] = self.incidents()
        self.assertEqual((i["appareil"], i["nb_alertes"]), ("cabinet-pc", 2))
        raisons = [d["raison"] for d in json.loads(i["score_detail"])]
        self.assertIn("Confirmé par le réseau et par l'appareil", raisons)

    def test_rendements_decroissants(self):
        """Trente alertes faibles différentes ne font pas un incident critique."""
        lignes = [{"gravite": "faible", "confiance": "moyenne", "compteur": 1,
                   "tactique": "decouverte", "source": "reseau", "signature_id": 2100000 + n,
                   "titre": None, "signature": f"s{n}"} for n in range(30)]
        score, detail, _ = calculer_score(lignes, "reconnaissance")
        self.assertLess(score, 40)
        self.assertEqual(score, round(sum(d["points"] for d in detail)) or score)

    def test_score_explique_point_par_point(self):
        self.ajouter(reseau(1000013, INTERNET, POSTE, 3389), reseau(1000014, INTERNET, POSTE, 3389))
        i = self.incidents()[0]
        detail = json.loads(i["score_detail"])
        self.assertTrue(detail[0]["raison"].startswith("Alerte principale"))
        self.assertAlmostEqual(sum(d["points"] for d in detail), i["score"], delta=2)

    def test_detail_regroupe_et_somme_egale_au_score(self):
        """6 partages parcourus = une ligne ; au-delà de 100, une ligne de plafond."""
        def ligne(sid, gravite, tactique, source="reseau", compteur=1):
            return {"gravite": gravite, "confiance": "elevee", "compteur": compteur,
                    "tactique": tactique, "source": source, "signature_id": sid,
                    "titre": f"t{sid}", "signature": f"s{sid}"}
        alertes = ([ligne(9000005, "eleve", "impact", "endpoint", 45),
                    ligne(9000006, "eleve", "impact", "endpoint", 46)]
                   + [ligne(1000011, "eleve", "decouverte") for _ in range(6)]
                   + [ligne(1000012, "moyen", "mouvement_lateral")])
        score, detail, _ = calculer_score(alertes, "ransomware")
        self.assertEqual(score, 100)
        self.assertEqual(sum(d["points"] for d in detail), 100)
        self.assertEqual(detail[-1]["raison"], "Score plafonné à 100")
        smb = [d for d in detail if "t1000011" in d["raison"]]
        self.assertEqual(len(smb), 1)
        self.assertIn("(6 appareils ou adresses)", smb[0]["raison"])

    def test_echelle_de_gravite(self):
        self.assertEqual([gravite_du_score(s) for s in (0, 15, 40, 70, 100)],
                         ["informatif", "faible", "moyen", "eleve", "eleve"])


if __name__ == "__main__":
    unittest.main()
