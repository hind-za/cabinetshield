"""Routes de la version 2 : incidents, appareils, couverture, journal, capteurs, rétention."""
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

from api.app import create_app  # noqa: E402
from collector import stockage  # noqa: E402
from collector.correlation import Correlateur  # noqa: E402
from collector.normaliser import normaliser  # noqa: E402
from commun import base as cbase  # noqa: E402
from commun import catalogue  # noqa: E402
from commun.temps import il_y_a, maintenant_utc  # noqa: E402
from endpoint import alertes as ep  # noqa: E402
from outils.retention import purger  # noqa: E402

CLE = (b"cle-de-test-0123456789abcdef-0123456789", "hmac")
JETON = "jeton-de-test-0123456789abcdef"
AUTH = {"Authorization": f"Bearer {JETON}"}
INTERNET = "198.51.100.7"


def reseau(sid, src, dest, port):
    return normaliser({"timestamp": maintenant_utc().replace("Z", "+00:00"),
                       "event_type": "alert", "src_ip": src, "src_port": 40000,
                       "dest_ip": dest, "dest_port": port, "proto": "TCP",
                       "alert": {"signature_id": sid, "signature": f"sig {sid}",
                                 "category": "Misc", "severity": 2}})[1]


class BaseV2(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp())
        self.db = self.dossier / "v2.db"
        self.ancres = self.dossier / "ancres.log"
        conn = cbase.ouvrir(self.db, "collecteur", cle=CLE)
        conn.execute("INSERT INTO etat_interne VALUES ('alias:192.168.1.20', 'cabinet-pc')")
        maintenant = maintenant_utc()
        for a in (reseau(1000016, INTERNET, "192.168.1.20", 22),           # SSH depuis Internet
                  ep.construire(9000011, "cabinet-pc", f"root@{INTERNET}", maintenant,
                                {"compte": "root"}, src_ip=INTERNET),
                  ep.construire(9000001, "cabinet-pc", "/srv/appat.xlsx", maintenant,
                                {"sha256_avant": "a", "sha256_apres": "b"}),
                  reseau(1000017, "192.168.1.40", "203.0.113.80", 104)):    # DICOM sortant
            stockage.enregistrer_alerte(conn, a)
        conn.commit()
        Correlateur(conn).cycle()
        conn.close()
        self.app = create_app(str(self.db), JETON, cle=CLE, chemin_ancres=self.ancres)
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def get(self, url):
        r = self.client.get(url, headers=AUTH)
        self.assertEqual(r.status_code, 200, (url, r.get_json()))
        return r.get_json()

    def sql(self, requete, params=()):
        conn = sqlite3.connect(self.db)
        try:
            return conn.execute(requete, params).fetchall()
        finally:
            conn.close()


class TestIncidents(BaseV2):
    def test_liste_tri_par_score(self):
        j = self.get("/api/incidents?tri=score")
        self.assertEqual(j["total"], 3)
        scores = [i["score"] for i in j["incidents"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertEqual(j["incidents"][0]["scenario"], "ransomware")     # appât : >= 85
        self.assertIn("scenario_libelle", j["incidents"][0])

    def test_detail_complet(self):
        inc = [i for i in self.get("/api/incidents")["incidents"]
               if i["scenario"] == "acces_distant"][0]
        d = self.get(f"/api/incidents/{inc['id']}")
        self.assertEqual(d["appareil"], "cabinet-pc")
        self.assertEqual(len(d["alertes"]), 2)                 # réseau + endpoint corrélés
        self.assertEqual({a["source"] for a in d["alertes"]}, {"reseau", "endpoint"})
        self.assertIsInstance(d["score_detail"], list)
        self.assertTrue(any(e["observee"] for e in d["etapes"]))
        self.assertTrue(d["scenario_description"])

    def test_filtres_et_erreurs(self):
        self.assertEqual(self.get("/api/incidents?scenario=exfiltration")["total"], 1)
        self.assertEqual(self.get("/api/incidents?ouverts=1")["total"], 3)
        r = self.client.get("/api/incidents?scenario=inconnu", headers=AUTH)
        self.assertEqual(r.status_code, 400)
        r = self.client.get("/api/incidents/999", headers=AUTH)
        self.assertEqual(r.status_code, 404)

    def test_changement_de_statut_s_applique_aux_alertes_et_se_journalise(self):
        inc = self.get("/api/incidents?scenario=acces_distant")["incidents"][0]
        r = self.client.patch(f"/api/incidents/{inc['id']}/statut", headers=AUTH,
                              json={"statut": "traitee"})
        self.assertEqual(r.status_code, 200)
        statuts = {s for (s,) in self.sql("SELECT statut FROM alerts WHERE incident_id = ?",
                                          (inc["id"],))}
        self.assertEqual(statuts, {"traitee"})
        derniere = self.sql("SELECT action, detail FROM admin_log ORDER BY id DESC LIMIT 1")[0]
        self.assertEqual(derniere[0], "changement_statut_incident")
        self.assertIn("2 alerte(s)", derniere[1])
        self.assertTrue(self.get("/api/journal/verification")["integre"])

    def test_statut_invalide(self):
        r = self.client.patch("/api/incidents/1/statut", headers=AUTH, json={"statut": "x"})
        self.assertEqual(r.status_code, 400)


class TestAppareilsCouvertureAlertes(BaseV2):
    def test_appareils_par_risque_et_alias(self):
        j = self.get("/api/appareils")["appareils"]
        self.assertEqual(j[0]["appareil"], "cabinet-pc")
        self.assertEqual(j[0]["adresses"], ["192.168.1.20"])
        self.assertGreaterEqual(j[0]["score_risque"], 85)
        self.assertEqual(j[0]["niveau"], "eleve")
        self.assertNotIn("192.168.1.20", [a["appareil"] for a in j])   # regroupé sous son nom

    def test_couverture(self):
        c = self.get("/api/couverture")
        self.assertEqual({s["scenario"] for s in c["scenarios"]}, set(catalogue.SCENARIOS))
        self.assertGreaterEqual(len(c["limites"]), 5)
        self.assertEqual(c["totaux"]["detections"], len(catalogue.SIGNATURES))
        vues = {d["signature_id"]: d["vue_30j"] for s in c["scenarios"] for e in s["etapes"]
                for d in e["detections"]}
        self.assertEqual(vues[9000001], 1)
        self.assertEqual(vues[1000013], 0)

    def test_alertes_v2_filtres_et_detail(self):
        self.assertEqual(self.get("/api/alerts?source=endpoint")["total"], 2)
        self.assertEqual(self.get("/api/alerts?scenario=exfiltration")["total"], 1)
        r = self.client.get("/api/alerts?source=disque", headers=AUTH)
        self.assertEqual(r.status_code, 400)
        a = self.get("/api/alerts?source=endpoint")["alertes"][0]
        d = self.get(f"/api/alerts/{a['id']}")
        self.assertIsInstance(d["details"], dict)
        self.assertTrue(d["mitre_nom"] and d["tactique_libelle"])

    def test_resume_avec_incidents(self):
        j = self.get("/api/summary")
        self.assertEqual(j["incidents_ouverts"], 3)
        self.assertGreaterEqual(j["score_max"], 85)

    def test_nouvelles_routes_protegees_par_le_jeton(self):
        for url in ("/api/incidents", "/api/incidents/1", "/api/appareils", "/api/couverture",
                    "/api/journal", "/api/journal/verification"):
            self.assertEqual(self.client.get(url).status_code, 401, url)


class TestJournalEtCapteurs(BaseV2):
    def test_verification_detecte_une_falsification(self):
        self.assertTrue(self.get("/api/journal/verification")["integre"])
        conn = sqlite3.connect(self.db)
        conn.execute("DROP TRIGGER admin_log_ajout_seul_maj")
        conn.execute("UPDATE admin_log SET detail = 'effacé' WHERE id = 1")
        conn.commit()
        conn.close()
        r = self.get("/api/journal/verification")
        self.assertEqual((r["integre"], r["rupture"]), (False, 1))

    def test_lecture_du_journal(self):
        j = self.get("/api/journal?page_size=2")
        self.assertEqual(len(j["entrees"]), 2)
        self.assertIn("empreinte", j["entrees"][0])

    def test_capteurs_endpoint_et_fenetre_d_erreur(self):
        maintenant = maintenant_utc()
        conn = sqlite3.connect(self.db)
        conn.execute("UPDATE collector_state SET dernier_cycle = ?, erreurs_lecture = 3, "
                     "derniere_erreur = 'ligne ignorée', derniere_erreur_le = ?",
                     (maintenant, il_y_a(minutes=10)))
        conn.execute("INSERT INTO capteurs (nom, libelle, dernier_cycle, erreurs, "
                     "derniere_erreur, derniere_erreur_le, info) VALUES ('endpoint.fichiers', "
                     "'Fichiers', ?, 1, 'x', ?, '{\"mode\": \"inotify\"}')",
                     (maintenant, maintenant))
        conn.commit()
        conn.close()
        j = self.get("/api/sensors/status")
        self.assertEqual(j["etat"], "actif")      # l'erreur date de plus de 5 minutes
        par_nom = {c["nom"]: c for c in j["capteurs"]}
        self.assertEqual(par_nom["endpoint.fichiers"]["etat"], "erreur")
        self.assertEqual(par_nom["endpoint.fichiers"]["info"], {"mode": "inotify"})


class TestRetention(BaseV2):
    def test_purge_des_alertes_traitees_anciennes(self):
        conn = cbase.ouvrir(self.db, "outils", cle=CLE)
        vieux = il_y_a(days=400)
        conn.execute("UPDATE alerts SET statut = 'traitee', derniere_vue = ? "
                     "WHERE scenario = 'exfiltration'", (vieux,))
        conn.execute("UPDATE incidents SET statut = 'traitee', derniere_vue = ? "
                     "WHERE scenario = 'exfiltration'", (vieux,))
        conn.execute("UPDATE alerts SET derniere_vue = ? WHERE signature_id = 9000001", (vieux,))
        conn.commit()
        simulation = purger(conn, 180, simulation=True)
        self.assertEqual(self.sql("SELECT COUNT(*) FROM alerts")[0][0], 4)
        bilan = purger(conn, 180)
        self.assertEqual(bilan, {**simulation, "simulation": False})
        self.assertEqual((bilan["alertes_supprimees"], bilan["incidents_supprimes"],
                          bilan["alertes_anciennes_non_traitees"]), (1, 1, 1))
        self.assertEqual(self.sql("SELECT COUNT(*) FROM alerts")[0][0], 3)
        self.assertEqual(self.sql("SELECT action FROM admin_log ORDER BY id DESC LIMIT 1")[0][0],
                         "purge")
        conn.close()
        self.assertTrue(self.get("/api/journal/verification")["integre"])


class TestDroitAcces(BaseV2):
    """Loi 09-08, art. 7 : retrouver tout ce qui concerne une adresse ou un compte."""

    def recherches(self):
        return [d for (d,) in self.sql("SELECT detail FROM admin_log WHERE action = "
                                       "'recherche_personne' ORDER BY id")]

    def test_filtre_par_adresse_ip(self):
        j = self.get(f"/api/alerts?ip={INTERNET}")
        self.assertEqual(sorted(a["signature_id"] for a in j["alertes"]), [1000016, 9000011])
        self.assertEqual(self.get("/api/alerts?ip=192.168.1.40")["total"], 1)
        self.assertEqual(self.recherches(), [f"ip={INTERNET}", "ip=192.168.1.40"])

    def test_filtre_par_compte(self):
        j = self.get("/api/alerts?compte=root")
        self.assertEqual([a["signature_id"] for a in j["alertes"]], [9000011])
        self.assertEqual(self.get("/api/alerts?compte=alice")["total"], 0)
        self.assertEqual(self.get(f"/api/alerts?compte=root&ip={INTERNET}")["total"], 1)

    def test_parametres_invalides(self):
        for url in ("/api/alerts?ip=pas-une-ip", "/api/alerts?compte=x%27%20OR%201%3D1%20--",
                    "/api/alerts?compte=", "/api/journal?contient="):
            r = self.client.get(url, headers=AUTH)
            self.assertEqual(r.status_code, 400, url)
        self.assertEqual(self.recherches(), [])

    def test_journal_filtre_et_trace(self):
        self.client.get("/api/alerts", headers={"Authorization": "Bearer faux"})
        j = self.get("/api/journal?contient=/api/alerts")
        actions = [e["action"] for e in j["entrees"]]
        self.assertIn("connexion_refusee", actions)
        self.assertNotIn("incident_cree", actions)
        self.assertEqual(self.get("/api/journal?contient=100%25")["total"], 0)   # % littéral
        self.assertTrue(self.get("/api/journal/verification")["integre"])


if __name__ == "__main__":
    unittest.main()
