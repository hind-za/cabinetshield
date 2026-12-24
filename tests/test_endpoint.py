"""Agent endpoint : analyses unitaires, puis intégration réelle sous Linux (inotify)."""
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
os.environ["CS_CLE_JOURNAL"] = ""   # isolation : jamais la clé de la machine (mode sans_cle)

from endpoint import integrite  # noqa: E402
from endpoint.authentification import Analyse, analyser  # noqa: E402
from endpoint.config import ErreurConfig, charger  # noqa: E402
from endpoint.fichiers import Fenetre  # noqa: E402

CLE = (b"cle-de-test-0123456789abcdef-0123456789", "hmac")
CLE_PUBLIQUE_SSH = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEgQ6p3P4b8eWyOqNmMwIuSw1nDhn+ufKVChihy2"
                    "ex6I claude-session-cabinetshield")
EMPREINTE_SSH = "SHA256:rTthwVyMm32yDVoETB5EGgKdewJfrZMJQISfP1Ism9A"   # ssh-keygen -lf
LINUX = sys.platform.startswith("linux")


class TestIntegrite(unittest.TestCase):
    def test_entropie_texte_et_chiffre(self):
        texte = ("Consultation de contrôle, patient informé. " * 200).encode()
        self.assertLess(integrite.entropie(texte), 5.5)
        self.assertGreater(integrite.entropie(os.urandom(65536)), 7.9)
        self.assertIsNone(integrite.entropie(b"court"))

    def test_masquage_cache_les_noms_et_reste_stable(self):
        racine = os.path.join(os.sep, "srv", "cabinet", "dossiers")
        chemin = os.path.join(racine, "BENNANI Fatima", "compte-rendu.pdf")
        m = integrite.masquer(chemin, [racine], CLE[0])
        self.assertNotIn("BENNANI", m)
        self.assertNotIn("compte-rendu", m)
        self.assertTrue(m.startswith("dossiers/[d-") and m.endswith("].pdf"))
        self.assertEqual(m, integrite.masquer(chemin, [racine], CLE[0]))
        self.assertNotEqual(m, integrite.masquer(chemin, [racine], b"autre" * 8))

    def test_masquage_hors_dossier_patient_inchange(self):
        self.assertEqual(integrite.masquer("/etc/passwd", ["/srv/x"], CLE[0]), "/etc/passwd")

    def test_noms_de_rancongiciel(self):
        self.assertEqual(integrite.ressemble_rancon("radio.dcm.locked"), ("extension", ".locked"))
        self.assertEqual(integrite.ressemble_rancon("LISEZ-MOI_DECRYPT.txt")[0], "note")
        self.assertEqual(integrite.ressemble_rancon("HOW_TO_RECOVER_FILES.html")[0], "note")
        for normal in ("suivi.txt", "radio.dcm", "~$rapport.docx", ".~lock.agenda.ods#",
                       "README.md", "compta.xlsx"):
            self.assertIsNone(integrite.ressemble_rancon(normal), normal)

    def test_empreinte_cle_ssh_comme_ssh_keygen(self):
        fp, commentaire = integrite.empreinte_cle_ssh(CLE_PUBLIQUE_SSH)
        self.assertEqual((fp, commentaire), (EMPREINTE_SSH, "claude-session-cabinetshield"))
        fp, _ = integrite.empreinte_cle_ssh('no-pty,from="10.0.0.1" ' + CLE_PUBLIQUE_SSH)
        self.assertEqual(fp, EMPREINTE_SSH)

    def test_fenetre_glissante(self):
        f = Fenetre(3, 60)
        self.assertIsNone(f.ajouter(0, "a"))
        self.assertIsNone(f.ajouter(1, "a"))             # même fichier : compté une fois
        self.assertIsNone(f.ajouter(2, "b"))
        self.assertIsNone(f.ajouter(100, "c"))           # a et b sont sortis de la fenêtre
        self.assertIsNone(f.ajouter(101, "d"))
        self.assertEqual(sorted(f.ajouter(102, "e")), ["c", "d", "e"])


class TestAnalyseJournaux(unittest.TestCase):
    def test_lignes_reconnues(self):
        cas = {
            ("sshd-session", "Failed password for invalid user admin from 198.51.100.7 port 51234 ssh2"):
                [("ssh_echec", "198.51.100.7", "admin", "password")],
            ("sshd", "Failed password for root from 2001:db8::5 port 22 ssh2"):
                [("ssh_echec", "2001:db8::5", "root", "password")],
            ("sshd-session", "Accepted publickey for imane from 192.168.1.5 port 50000 ssh2: ED25519 SHA256:x"):
                [("ssh_succes", "192.168.1.5", "imane", "publickey")],
            ("sudo", "  alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"):
                [("sudo_echec", "alice", 3, "/usr/bin/apt update")],
            ("sudo", "bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash"):
                [("sudo_refuse", "bob", "/bin/bash")],
            ("sudo", "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl stop suricata"):
                [("sudo_ok", "alice", "root", "/usr/bin/systemctl stop suricata")],
            ("sudo", "cabinetshield : a password is required ; PWD=/home/x ; USER=root ; COMMAND=/usr/bin/true"):
                [],
            ("useradd", "new user: name=mallory, UID=1001, GID=1001, home=/home/mallory, shell=/bin/bash"):
                [("compte_cree", "mallory")],
            ("systemd", "Stopped suricata.service - Suricata IDS/IDP daemon."):
                [("service_arrete", "suricata.service")],
            ("systemd", "Stopped target multi-user.target - Multi-User System."):
                [("arret_systeme",)],
            ("cron", "Failed password for root from 1.2.3.4 port 1 ssh2"): [],
        }
        for (prog, message), attendu in cas.items():
            self.assertEqual(analyser(prog, message), attendu, message)

    def analyse(self):
        return Analyse(charger(None), "cabinet-pc")

    def test_force_brute_puis_succes(self):
        a = self.analyse()
        for i in range(5):
            a.traiter(("ssh_echec", "198.51.100.7", f"user{i}", "password"), 1000 + i)
        self.assertEqual([x["signature_id"] for x in a.alertes], [9000010])
        self.assertEqual(json.loads(a.alertes[0]["details"])["echecs"], 5)
        a.traiter(("ssh_succes", "198.51.100.7", "root", "password"), 1010)
        self.assertEqual([x["signature_id"] for x in a.alertes], [9000010, 9000011, 9000015])
        self.assertEqual(a.alertes[1]["src_ip"], "198.51.100.7")

    def test_echecs_espaces_ne_declenchent_pas(self):
        a = self.analyse()
        for i in range(10):
            a.traiter(("ssh_echec", "198.51.100.7", "root", "password"), 1000 + i * 200)
        self.assertEqual(a.alertes, [])

    def test_connexion_normale_seulement_tracee(self):
        a = self.analyse()
        a.traiter(("ssh_succes", "192.168.1.5", "imane", "publickey"), 1000)
        self.assertEqual([x["signature_id"] for x in a.alertes], [9000015])

    def test_arret_de_service_sauf_pendant_l_arret_du_systeme(self):
        a = self.analyse()
        a.traiter(("service_arrete", "suricata.service"), 1000)
        a.traiter(("service_arrete", "cups.service"), 1001)          # non surveillé
        self.assertEqual([x["signature_id"] for x in a.alertes], [9000017])
        a.alertes.clear()
        a.traiter(("arret_systeme",), 2000)
        a.traiter(("service_arrete", "suricata.service"), 2005)
        self.assertEqual(a.alertes, [])


class TestConfig(unittest.TestCase):
    def test_valeurs_par_defaut(self):
        c = charger(None)
        self.assertEqual(c["patients"]["seuil_modifications"], 20)
        self.assertEqual(c["general"]["ouverture"], (8 * 60, 19 * 60))

    def test_option_inconnue_refusee(self):
        d = Path(tempfile.mkdtemp())
        try:
            (d / "c.toml").write_text("[patients]\nseuil_modifs = 3\n")
            with self.assertRaises(ErreurConfig):
                charger(d / "c.toml")
            (d / "c.toml").write_text("[patients]\nseuil_modifications = \"trois\"\n")
            with self.assertRaises(ErreurConfig):
                charger(d / "c.toml")
        finally:
            shutil.rmtree(d)


@unittest.skipUnless(LINUX, "intégration inotify : Linux seulement")
class TestAgentReel(unittest.TestCase):
    """L'agent complet sur un vrai dossier, avec inotify, une base SQLite et un auth.log."""

    def setUp(self):
        from endpoint.agent import Agent
        self.Agent = Agent
        self.d = Path(tempfile.mkdtemp())
        self.patients = self.d / "dossiers"
        for n in range(30):
            p = self.patients / f"P{n:03d}"
            p.mkdir(parents=True)
            (p / "suivi.txt").write_text(f"Patient fictif {n}. Consultation, RAS.\n" * 40)
        self.appat = self.patients / "!000_Comptabilite.xlsx"
        self.appat.write_text("numero;nom;montant\n" * 100)
        (self.d / "etc").mkdir()
        self.systeme = self.d / "etc" / "sudoers"
        self.systeme.write_text("root ALL=(ALL) ALL\n")
        (self.d / "home" / "alice" / ".ssh").mkdir(parents=True)
        self.cles = self.d / "home" / "alice" / ".ssh" / "authorized_keys"
        self.cles.write_text("")
        self.authlog = self.d / "auth.log"
        self.authlog.write_text("")
        self.auditlog = self.d / "audit.log"
        self.auditlog.write_text("")
        self.config = charger(None)
        self.config["general"].update(appareil="cabinet-pc", intervalle=0.2,
                                      adresses=["192.168.1.20"],
                                      jours_ouverture=[1, 2, 3, 4, 5, 6, 7],
                                      ouverture=(0, 24 * 60))
        self.config["patients"]["dossiers"] = [str(self.patients)]
        self.config["appats"]["fichiers"] = [str(self.appat)]
        self.config["systeme"]["chemins"] = [str(self.systeme)]
        self.config["systeme"]["motifs_cron"] = []
        self.config["cles_ssh"]["motifs"] = [str(self.d / "home" / "*" / ".ssh" /
                                                 "authorized_keys")]
        self.config["authentification"].update(source="fichier", fichier=str(self.authlog))
        self.config["auditd"]["fichier"] = str(self.auditlog)
        self.db = self.d / "ep.db"
        self.agent = self.Agent(self.config, self.db, cle=CLE)
        self.agent.demarrer()

    def tearDown(self):
        try:
            self.agent.fermer()
        except sqlite3.ProgrammingError:
            pass
        shutil.rmtree(self.d, ignore_errors=True)

    def cycles(self, n=3):
        for _ in range(n):
            self.agent.cycle()

    def alertes(self):
        conn = sqlite3.connect(self.db)
        conn.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in conn.execute("SELECT * FROM alerts ORDER BY id")]
        finally:
            conn.close()

    def sids(self):
        return [a["signature_id"] for a in self.alertes()]

    def test_premiere_reference_silencieuse(self):
        self.cycles(2)
        self.assertEqual(self.alertes(), [])
        self.assertEqual(self.agent.fichiers.mode, "inotify")

    def test_appat_modifie_alerte_en_moins_d_une_seconde(self):
        debut = time.monotonic()
        with open(self.appat, "a") as f:
            f.write("chiffré\n")
        self.cycles(1)
        self.assertLess(time.monotonic() - debut, 1.0)
        self.assertIn(9000001, self.sids())
        d = json.loads(self.alertes()[-1]["details"])
        self.assertNotEqual(d["sha256_avant"], d["sha256_apres"])

    def test_appat_ouvert_mais_pas_par_l_agent_lui_meme(self):
        self.cycles(2)
        self.assertEqual(self.sids(), [])               # l'agent a lu l'appât au démarrage
        self.appat.read_text()
        self.cycles(1)
        self.assertEqual(self.sids(), [9000003])

    def test_appat_supprime(self):
        self.appat.unlink()
        self.cycles(1)
        self.assertEqual(self.sids(), [9000002])

    def test_rancongiciel_simule(self):
        for f in sorted(self.patients.glob("P0*/suivi.txt"))[:25]:
            f.write_bytes(os.urandom(8192))
            f.rename(f.with_suffix(".txt.locked"))
        (self.patients / "LISEZ-MOI_DECRYPT.txt").write_text("payez")
        self.cycles(2)
        sids = set(self.sids())
        self.assertTrue({9000004, 9000005, 9000006} <= sids, sids)
        par_sid = {a["signature_id"]: a for a in self.alertes()}
        self.assertEqual(par_sid[9000005]["compteur"], 25)        # une alerte, 25 fichiers
        for a in self.alertes():                                   # aucun nom en clair
            self.assertNotIn("suivi", a["objet"] + (a["details"] or ""))

    def test_import_de_nombreux_nouveaux_fichiers_sans_alerte(self):
        nouveau = self.patients / "IMPORT_DICOM"
        nouveau.mkdir()
        for i in range(60):
            (nouveau / f"IM{i:04d}.dcm").write_bytes(os.urandom(4096))
        self.cycles(3)
        self.assertEqual(self.sids(), [])

    def test_fichier_systeme_modifie(self):
        with open(self.systeme, "a") as f:
            f.write("mallory ALL=(ALL) NOPASSWD: ALL\n")
        self.cycles(1)
        self.assertEqual(self.sids(), [9000007])

    def test_nouvelle_cle_ssh(self):
        self.cles.write_text(CLE_PUBLIQUE_SSH + "\n")
        self.cycles(2)
        [a] = self.alertes()
        self.assertEqual(a["signature_id"], 9000008)
        self.assertEqual(json.loads(a["details"])["empreinte"], EMPREINTE_SSH)

    def test_journal_d_authentification(self):
        with open(self.authlog, "a") as f:
            for i in range(6):
                f.write(f"Dec 16 10:00:0{i} cabinet sshd-session[123]: Failed password for root "
                        f"from 198.51.100.7 port 4000{i} ssh2\n")
            f.write("Dec 16 10:00:09 cabinet sshd-session[124]: Accepted password for root "
                    "from 198.51.100.7 port 40009 ssh2\n")
        self.cycles(1)
        self.assertEqual(self.sids(), [9000010, 9000011, 9000015])

    def test_attribution_auditd(self):
        self.cycles(1)                    # l'agent repère la fin actuelle d'audit.log
        t = int(time.time())
        with open(self.auditlog, "a") as f:
            f.write(f'type=SYSCALL msg=audit({t}.100:777): arch=c000003e syscall=257 success=yes '
                    f'exit=3 auid=0 uid=0 euid=0 comm="python3" exe="/usr/bin/python3" '
                    f'key="cs_appat"\n')
            f.write(f'type=CWD msg=audit({t}.100:777): cwd="/"\n')
            f.write(f'type=PATH msg=audit({t}.100:777): item=0 name="{self.appat}" '
                    f'nametype=NORMAL\n')
            f.write(f'type=EOE msg=audit({t}.100:777): \n')
        with open(self.appat, "a") as f:
            f.write("x\n")
        self.cycles(1)
        d = json.loads(self.alertes()[-1]["details"])
        self.assertEqual((d["programme"], d["utilisateur"]), ("/usr/bin/python3", "root"))

    def test_changement_pendant_que_l_agent_est_arrete(self):
        self.agent.fermer()
        with open(self.appat, "a") as f:
            f.write("modifié pendant l'arrêt\n")
        self.agent = self.Agent(self.config, self.db, cle=CLE)
        self.agent.demarrer()                     # le contrôle complet le rattrape
        self.assertEqual(self.sids(), [9000001])

    def references(self):
        conn = sqlite3.connect(self.db)
        try:
            return dict(conn.execute("SELECT chemin, groupe FROM fim_reference"))
        finally:
            conn.close()

    def test_reference_sans_chemin_patient_en_clair(self):
        refs = self.references()
        patients = [c for c, g in refs.items() if g == "patients"]
        self.assertEqual(len(patients), 30)
        for c in patients:
            self.assertTrue(c.startswith("h:"), c)
            self.assertNotIn("suivi", c)
        self.assertIn(str(self.appat), refs)                 # appât et système : en clair
        self.assertIn(str(self.systeme), refs)

    def test_suppressions_pendant_l_arret_avec_references_masquees(self):
        self.agent.fermer()
        for f in sorted(self.patients.glob("P0*/suivi.txt"))[:25]:
            f.unlink()
        self.agent = self.Agent(self.config, self.db, cle=CLE)
        self.agent.demarrer()                     # le contrôle complet le rattrape
        self.assertEqual(self.sids(), [9000009])
        a = self.alertes()[0]
        self.assertNotIn("suivi", a["objet"] + (a["details"] or ""))
        self.assertEqual(len([g for g in self.references().values() if g == "patients"]), 5)

    def test_anciennes_references_en_clair_converties(self):
        self.agent.fermer()
        self.db.unlink()
        self.config["general"]["masquer_noms_patients"] = False
        self.agent = self.Agent(self.config, self.db, cle=CLE)
        self.agent.demarrer()
        self.assertTrue(any("suivi" in c for c in self.references()))
        self.agent.fermer()
        self.config["general"]["masquer_noms_patients"] = True
        self.agent = self.Agent(self.config, self.db, cle=CLE)
        self.agent.demarrer()
        self.cycles(1)
        self.assertFalse(any("suivi" in c for c in self.references()))
        self.assertEqual(self.sids(), [])          # conversion silencieuse
        conn = sqlite3.connect(self.db)
        try:
            detail = conn.execute("SELECT detail FROM admin_log WHERE action = "
                                  "'reference_integrite_convertie'").fetchone()[0]
        finally:
            conn.close()
        self.assertIn("30 référence(s)", detail)

    def test_sante_des_capteurs_et_alias(self):
        self.cycles(1)
        conn = sqlite3.connect(self.db)
        try:
            noms = {r[0] for r in conn.execute("SELECT nom FROM capteurs")}
            alias = conn.execute("SELECT valeur FROM etat_interne WHERE cle = "
                                 "'alias:192.168.1.20'").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(noms, {"endpoint.fichiers", "endpoint.authentification",
                                "endpoint.auditd"})
        self.assertEqual(alias, "cabinet-pc")


if __name__ == "__main__":
    unittest.main()
