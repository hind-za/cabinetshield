"""Banc d'essai (scripts/banc-essai.py) : calcul des résultats, sans root ni Suricata."""
import importlib.util
import re
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("banc", RACINE / "scripts" / "banc-essai.py")
banc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(banc)

T0 = 1_800_000_000.0


class TestBanc(unittest.TestCase):
    def evaluer(self, etape, observations, muettes=frozenset()):
        return banc.evaluer([(etape, T0)], observations, set(muettes))[0]

    def test_delai_de_la_derniere_detection_attendue(self):
        vue = banc.iso(T0 + 1)
        l = self.evaluer("rancongiciel_poste", [
            (T0 + 1, {9000004: vue}), (T0 + 2, {9000004: vue, 9000006: vue}),
            (T0 + 3.5, {9000004: vue, 9000005: vue, 9000006: vue})])
        self.assertEqual((l["etat"], l["delai"]), ("oui", 3.5))

    def test_alerte_anterieure_a_l_etape_ignoree(self):
        l = self.evaluer("ssh_internet", [(T0 + 1, {1000016: banc.iso(T0 - 5)})])
        self.assertEqual((l["etat"], l["delai"], l["manquantes"]), ("NON", None, {1000016}))

    def test_regle_sous_limite_non_mesurable(self):
        self.assertEqual(self.evaluer("ssh_internet", [], {1000016})["etat"], "non mesurable")
        # une détection manquante qui n'est pas sous limite reste un échec
        self.assertEqual(self.evaluer("rancongiciel_poste", [], {9000004})["etat"], "NON")

    def test_limites_lues_dans_les_vraies_regles(self):
        regles = (RACINE / "config" / "suricata" / "local.rules").read_text(encoding="utf-8")
        limites = banc.durees_limites(regles)
        self.assertEqual(limites[1000012], 86400)
        self.assertEqual(limites[1000011], 60)
        self.assertNotIn(1000002, limites)          # « type threshold » : pas de silence

    def test_etapes_identiques_a_la_simulation(self):
        script = (RACINE / "scripts" / "simuler-attaques.sh").read_text(encoding="utf-8")
        jouees = (set(re.findall(r"^\s+rejouer (\w+)", script, re.M))
                  | set(re.findall(r"^\s+marque (\w+)$", script, re.M)))
        self.assertEqual(jouees, set(banc.ETAPES))
        for scenario, _, sids in banc.ETAPES.values():
            self.assertIn(scenario, banc.SCENARIOS)
            self.assertLessEqual(sids, set(banc.SIGNATURES))

    def test_rapport_et_insertion(self):
        lignes = [self.evaluer("ssh_internet", [(T0 + 1.2, {1000016: banc.iso(T0 + 1)})]),
                  self.evaluer("rdp_internet", []), self.evaluer("smb_internet", [], {1000010})]
        texte = banc.rapport(lignes, set(), {1000022}, 60, "test")
        self.assertIn("**Étapes détectées : 1 sur 2 mesurables**", texte)
        self.assertIn("1,2 s", texte)
        self.assertIn("NON (manque 1000013)", texte)
        self.assertIn("1000022 Balayage de ports", texte)
        document = (RACINE / "docs" / "banc-essai.md").read_text(encoding="utf-8")
        une_fois = banc.inserer(document, texte)
        self.assertEqual(banc.inserer(une_fois, texte), une_fois)      # relançable
        self.assertIn("## Limites de l'essai", une_fois)
        with self.assertRaises(ValueError):
            banc.inserer("sans repères", texte)


if __name__ == "__main__":
    unittest.main()
