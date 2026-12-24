"""Commande cabinetshield-outils écrite par l'installeur (exécutée ici avec un faux runuser)."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
INSTALLEUR = (RACINE / "scripts" / "installer.sh").read_text(encoding="utf-8")
ADRESSES = "10.0.2.15 fd17:625c:f037:2:a00:27ff:fef0:c954 "


@unittest.skipIf(os.name == "nt", "script shell : Linux seulement")
class TestCommandeOutils(unittest.TestCase):
    def lancer(self, uid):
        script = re.search(r"cabinetshield-outils <<'EOF2'\n(.*?)\nEOF2\n", INSTALLEUR, re.S).group(1)
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "environnement").write_text(
                f'CS_DB=/x/base.db\nCS_ADRESSES_APPAREIL="{ADRESSES}"\n# commentaire l\'appareil\n')
            # Faux programmes : id donne l'utilisateur voulu, python3 affiche ce qu'il reçoit
            faux = {"id": f"echo {uid}",
                    "runuser": 'echo "compte=$2"; shift 3; exec "$@"',
                    "python3": 'echo "adresses=[$CS_ADRESSES_APPAREIL]"; echo "args=$*"'}
            for nom, corps in faux.items():
                (d / nom).write_text(f"#!/bin/sh\n{corps}\n")
                (d / nom).chmod(0o755)
            script = (script.replace("/etc/cabinetshield/environnement", str(d / "environnement"))
                      .replace("/opt/cabinetshield", str(d)))
            r = subprocess.run(["sh", "-c", script, "outils", "verifier-journal"], text=True,
                               capture_output=True, env={"PATH": f"{d}:/usr/bin:/bin"})
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_plusieurs_adresses_ip(self):
        for uid in (0, 1000):
            with self.subTest(uid=uid):
                sortie = self.lancer(uid)
                self.assertIn(f"adresses=[{ADRESSES}]", sortie)
                self.assertIn("args=-m outils --db /x/base.db verifier-journal", sortie)

    def test_root_passe_par_le_compte_de_service(self):
        self.assertIn("compte=cabinetshield-svc", self.lancer(0))
        self.assertNotIn("compte=", self.lancer(1000))

    def test_environnement_jamais_decoupe(self):
        self.assertNotIn("xargs", INSTALLEUR)


if __name__ == "__main__":
    unittest.main()
