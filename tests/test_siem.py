"""Export vers un SIEM : format CEF, transport syslog, reprise après panne, lecture seule."""
import json
import os
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
os.environ["CS_CLE_JOURNAL"] = ""   # isolation : jamais la clé de la machine (mode sans_cle)

from collector.collecteur import Collecteur  # noqa: E402
from siem.export import Destination, Export, cef, syslog  # noqa: E402

SCHEMA = RACINE / "docs" / "schema.sql"
ECHANTILLON = RACINE / "tests" / "data" / "eve_alerts_sample.json"


def champs_cef(ligne):
    """Découpe « ... CEF:0|a|b|c|d|e|f|ext » en (7 champs d'en-tête, extension brute)."""
    corps = ligne[ligne.index("CEF:0|"):]
    champs, courant, i = [], "", 0
    while len(champs) < 7:
        c = corps[i]
        if c == "\\":
            courant += corps[i:i + 2]
            i += 2
            continue
        if c == "|":
            champs.append(courant)
            courant = ""
        else:
            courant += c
        i += 1
    return champs, corps[i:]


class FauxSIEM:
    """Serveur syslog minimal (UDP ou TCP) qui garde les lignes reçues."""

    def __init__(self, protocole):
        self.protocole, self.lignes = protocole, []
        type_ = socket.SOCK_DGRAM if protocole == "udp" else socket.SOCK_STREAM
        self.sock = socket.socket(socket.AF_INET, type_)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.settimeout(0.2)
        if protocole == "tcp":
            self.sock.listen()
        self._arret = threading.Event()
        self._fil = threading.Thread(target=self._recevoir, daemon=True)
        self._fil.start()

    @property
    def url(self):
        return f"{self.protocole}://127.0.0.1:{self.port}"

    def _recevoir(self):
        tampon, client = b"", None
        while not self._arret.is_set():
            try:
                if self.protocole == "udp":
                    self.lignes.append(self.sock.recv(65535).decode("utf-8"))
                    continue
                if client is None:
                    client, _ = self.sock.accept()
                    client.settimeout(0.2)
                donnees = client.recv(65535)
                if not donnees:
                    client = None
                    continue
                tampon += donnees
                *completes, tampon = tampon.split(b"\n")
                self.lignes += [l.decode("utf-8") for l in completes]
            except socket.timeout:
                continue
            except OSError:
                return

    def attendre(self, n, delai=3.0):
        import time
        fin = time.monotonic() + delai
        while len(self.lignes) < n and time.monotonic() < fin:
            time.sleep(0.02)
        return self.lignes

    def fermer(self):
        self._arret.set()
        self._fil.join(1)
        self.sock.close()


class BaseSIEM(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp())
        self.db = self.dossier / "t.db"
        eve = self.dossier / "eve.json"
        shutil.copy(ECHANTILLON, eve)
        c = Collecteur(eve, self.db, SCHEMA)          # vraie base, remplie par le vrai collecteur
        c.cycle()
        c.correlateur.cycle()
        c.base.conn.commit()
        c.base.fermer()
        self.position = self.dossier / "siem-position.json"
        self.serveurs = []

    def tearDown(self):
        for s in self.serveurs:
            s.fermer()
        shutil.rmtree(self.dossier, ignore_errors=True)

    def serveur(self, protocole="tcp"):
        s = FauxSIEM(protocole)
        self.serveurs.append(s)
        return s

    def export(self, url, depuis_debut=True):
        e = Export(self.db, Destination(url), self.position, depuis_debut=depuis_debut,
                   hote="cabinet-test")
        self.addCleanup(e.destination.fermer)
        return e

    def nb(self, table):
        conn = sqlite3.connect(self.db)
        try:
            return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        finally:
            conn.close()


class TestFormat(unittest.TestCase):
    def test_echappement_cef(self):
        ligne = cef("1|2", "titre | avec\\barre", 5,
                    [("msg", "a=b c\\d"), ("cs1Label", "x"), ("cs1", "ligne1\nligne2")])
        entete, ext = champs_cef(ligne)
        self.assertEqual(entete[4], "1\\|2")
        self.assertEqual(entete[5], "titre \\| avec\\\\barre")
        self.assertIn("msg=a\\=b c\\\\d", ext)
        self.assertIn("cs1=ligne1\\nligne2", ext)

    def test_pas_d_injection_de_ligne_syslog(self):
        """Un titre d'alerte contrôlé par un attaquant ne peut pas fabriquer un 2e message."""
        hostile = "ok\n<13>1 2026-01-01T00:00:00Z faux cabinetshield - alerte - CEF:0|faux"
        ligne = syslog(cef(1, hostile, 8, [("msg", hostile)]), "eleve", "alerte", "h", "-")
        self.assertNotIn("\n", ligne)
        self.assertNotIn("\r", ligne)
        self.assertEqual(ligne.count("<"), 3)   # le vrai PRI, puis le faux, neutralisé, 2 fois
        self.assertTrue(ligne.startswith("<163>1 "))   # local4 (20) * 8 + gravité 3

    def test_destination_invalide_refusee(self):
        for url in ("http://x:80", "tcp://", "x"):
            with self.assertRaises(ValueError):
                Destination(url)
        self.assertEqual(Destination("tls://siem.local").port, 6514)
        self.assertEqual(Destination("udp://10.0.0.5").port, 514)


class TestExport(BaseSIEM):
    def test_tcp_alertes_et_incidents(self):
        s = self.serveur("tcp")
        e = self.export(s.url)
        n = e.cycle()
        attendus = self.nb("alerts") + self.nb("incidents")
        self.assertEqual(n, attendus)
        lignes = s.attendre(attendus)
        self.assertEqual(len(lignes), attendus)
        for l in lignes:
            self.assertRegex(l, r"^<1\d\d>1 \S+ cabinet-test cabinetshield - (alerte|incident) - CEF:0\|")
        alerte = next(l for l in lignes if " alerte - " in l)
        entete, ext = champs_cef(alerte)
        self.assertEqual(entete[1:4], ["CabinetShield", "CabinetShield", "2.0"])
        self.assertIn("externalId=alerte-", ext)
        self.assertIn("src=", ext)
        if self.nb("incidents"):
            incident = next(l for l in lignes if " incident - " in l)
            self.assertIn("cn1Label=score", incident)

    def test_udp(self):
        s = self.serveur("udp")
        n = self.export(s.url).cycle()
        self.assertEqual(len(s.attendre(n)), n)

    def test_rien_n_est_envoye_deux_fois(self):
        s = self.serveur("tcp")
        e = self.export(s.url)
        premier = e.cycle()
        self.assertEqual(e.cycle(), 0)
        # Un redémarrage reprend à la position enregistrée
        self.assertEqual(self.export(s.url).cycle(), 0)
        self.assertEqual(len(s.attendre(premier)), premier)

    def test_alerte_modifiee_renvoyee(self):
        s = self.serveur("tcp")
        e = self.export(s.url)
        e.cycle()
        conn = sqlite3.connect(self.db)
        with conn:
            conn.execute("UPDATE alerts SET statut = 'traitee', maj_le = '2099-01-01T00:00:00Z' "
                         "WHERE id = 1")
        conn.close()
        self.assertEqual(e.cycle(), 1)

    def test_siem_injoignable_rien_n_est_perdu(self):
        libre = socket.socket()
        libre.bind(("127.0.0.1", 0))
        port = libre.getsockname()[1]
        libre.close()                                  # port fermé : connexion refusée
        e = self.export(f"tcp://127.0.0.1:{port}")
        self.assertEqual(e.cycle(), 0)
        self.assertEqual(e.cycle(), 0)
        # Le SIEM revient : tout l'historique part, une seule fois
        s = self.serveur("tcp")
        e.destination = Destination(s.url)
        attendus = self.nb("alerts") + self.nb("incidents")
        self.assertEqual(e.cycle(), attendus)
        self.assertEqual(e.cycle(), 0)

    def test_premier_lancement_sans_historique(self):
        s = self.serveur("tcp")
        e = self.export(s.url, depuis_debut=False)
        self.assertTrue(self.position.exists())        # position écrite dès le démarrage
        self.assertEqual(e.cycle(), 0)                 # l'historique n'est pas renvoyé
        conn = sqlite3.connect(self.db)
        with conn:
            conn.execute("UPDATE alerts SET maj_le = '2099-01-01T00:00:00Z' WHERE id = 1")
        conn.close()
        self.assertEqual(e.cycle(), 1)                 # une nouveauté, si

    def test_base_ouverte_en_lecture_seule(self):
        e = self.export(self.serveur("tcp").url)
        conn = e._base()
        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM alerts")
        finally:
            conn.close()

    def test_lots_bornes(self):
        import siem.export as module
        s = self.serveur("tcp")
        e = self.export(s.url)
        ancien = module.TAILLE_LOT
        module.TAILLE_LOT = 1
        try:
            total, n = 0, None
            while n != 0:
                n = e.cycle()
                self.assertLessEqual(n, 2)             # au plus 1 alerte + 1 incident
                total += n
        finally:
            module.TAILLE_LOT = ancien
        self.assertEqual(total, self.nb("alerts") + self.nb("incidents"))
        self.assertEqual(json.loads(self.position.read_text())["alerts"]["ids"] != [], True)



@unittest.skipUnless(shutil.which("openssl"), "openssl absent")
class TestTLS(BaseSIEM):
    """tls:// : chiffré, et un faux SIEM (certificat non reconnu) est refusé."""

    def setUp(self):
        super().setUp()
        import ssl
        import subprocess
        self.cert, self.cle = self.dossier / "siem.pem", self.dossier / "siem.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", str(self.cle), "-out", str(self.cert)],
                       check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.cert, self.cle)
        self.ecoute = socket.socket()
        self.ecoute.bind(("127.0.0.1", 0))
        self.ecoute.listen()
        self.port = self.ecoute.getsockname()[1]
        self.recu = []

        def servir():
            while True:
                try:
                    brut, _ = self.ecoute.accept()
                except OSError:
                    return
                try:
                    with ctx.wrap_socket(brut, server_side=True) as c:
                        c.settimeout(2)
                        tampon = b""
                        while not tampon.endswith(b"\n"):
                            d = c.recv(65535)
                            if not d:
                                break
                            tampon += d
                        self.recu += tampon.decode().splitlines()
                except (OSError, ssl.SSLError):
                    pass                                   # client qui refuse le certificat
        threading.Thread(target=servir, daemon=True).start()
        self.addCleanup(self.ecoute.close)

    def test_tls_avec_autorite_du_siem(self):
        e = Export(self.db, Destination(f"tls://localhost:{self.port}", ca=str(self.cert)),
                   self.position, depuis_debut=True, hote="h")
        n = e.cycle()
        e.destination.fermer()
        self.assertGreater(n, 0)
        import time
        for _ in range(100):
            if len(self.recu) >= n:
                break
            time.sleep(0.02)
        self.assertEqual(len(self.recu), n)

    def test_certificat_inconnu_refuse(self):
        e = Export(self.db, Destination(f"tls://localhost:{self.port}"),  # pas d'autorité
                   self.position, depuis_debut=True, hote="h")
        self.assertEqual(e.cycle(), 0)                 # rien d'envoyé à un SIEM non vérifié
        self.assertEqual(json.loads(self.position.read_text())["alerts"]["maj"], "")


if __name__ == "__main__":
    unittest.main()
