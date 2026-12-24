"""Banc d'essai des règles Suricata : chaque scénario sur un vrai Suricata, hors ligne.

Pour chaque pcap de tests/pcaps.py, on vérifie que les règles attendues se déclenchent ET
qu'aucune autre ne se déclenche (le pcap « trafic_normal » ne doit produire aucune alerte).
Le test est ignoré si Suricata ou scapy est absent (poste de développement Windows).
Le scénario de volume (105 Mo) ne tourne que si CS_TEST_VOLUME=1.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
os.environ["CS_CLE_JOURNAL"] = ""   # isolation : jamais la clé de la machine (mode sans_cle)

from commun import catalogue  # noqa: E402

REGLES = RACINE / "config" / "suricata" / "local.rules"
CONFIG = Path("/etc/suricata/suricata.yaml")

try:
    sys.path.insert(0, str(RACINE / "tests"))
    import pcaps  # noqa: E402
except ImportError:
    pcaps = None


def lancer_suricata(pcap, sortie):
    sortie.mkdir(parents=True, exist_ok=True)
    subprocess.run(["suricata", "-c", str(CONFIG), "-r", str(pcap), "-S", str(REGLES),
                    "-l", str(sortie), "-k", "none", "--set", "unix-command.enabled=no"],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
    sids = set()
    with open(sortie / "eve.json", encoding="utf-8") as f:
        for ligne in f:
            e = json.loads(ligne)
            if e.get("event_type") == "alert":
                sids.add(e["alert"]["signature_id"])
    return sids


@unittest.skipUnless(shutil.which("suricata") and CONFIG.exists() and pcaps,
                     "Suricata ou scapy absent")
class TestReglesSuricata(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dossier = Path(tempfile.mkdtemp())
        cls.attendus = pcaps.ecrire(cls.dossier,
                                    avec_volume=os.environ.get("CS_TEST_VOLUME") == "1")
        cls.resultats = {nom: lancer_suricata(cls.dossier / f"{nom}.pcap",
                                              cls.dossier / f"sortie_{nom}")
                         for nom in cls.attendus}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dossier, ignore_errors=True)

    def test_chaque_scenario_declenche_exactement_ses_regles(self):
        for nom, attendus in self.attendus.items():
            with self.subTest(scenario=nom):
                self.assertEqual(self.resultats[nom], attendus)

    def test_trafic_normal_sans_faux_positif(self):
        self.assertEqual(self.resultats["trafic_normal"], set())

    def test_toutes_les_regles_reseau_sont_testees(self):
        testees = set().union(*self.attendus.values()) | {1000001, 1000002, 1000003}
        if "volume_sortant" not in self.attendus:
            testees.add(1000021)          # testée seulement avec CS_TEST_VOLUME=1
        reseau = {sid for sid, r in catalogue.SIGNATURES.items() if r.source == "reseau"}
        self.assertEqual(reseau - testees, set())


class TestCoherenceRegles(unittest.TestCase):
    """Sans Suricata : le fichier de règles et le catalogue disent la même chose."""

    def test_chaque_sid_du_fichier_est_au_catalogue(self):
        import re
        sids = {int(s) for s in re.findall(r"sid:(\d+);", REGLES.read_text("utf-8"))}
        reseau = {sid for sid, r in catalogue.SIGNATURES.items() if r.source == "reseau"}
        self.assertEqual(sids, reseau)

    def test_metadata_mitre_coherente(self):
        import re
        for ligne in REGLES.read_text("utf-8").splitlines():
            m = re.search(r"metadata:mitre (\S+), scenario (\w+);.*sid:(\d+);", ligne)
            if m:
                r = catalogue.SIGNATURES[int(m.group(3))]
                self.assertEqual((r.mitre, r.scenario), (m.group(1), m.group(2)), ligne[:60])
