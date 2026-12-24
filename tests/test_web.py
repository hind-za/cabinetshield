"""Tests de l'interface web servie par l'API (en-têtes, accès sans jeton, règles anti-XSS)."""
import importlib.util
import json
import re
import shutil
import os
import sys
import tempfile
import unittest
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
os.environ["CS_CLE_JOURNAL"] = ""   # isolation : jamais la clé de la machine (mode sans_cle)

from api.app import create_app  # noqa: E402
from collector.collecteur import Collecteur  # noqa: E402
from commun import catalogue  # noqa: E402

WEB = RACINE / "web"
JETON = "jeton-de-test-0123456789abcdef"


class TestServiceWeb(unittest.TestCase):
    def setUp(self):
        self.dossier = Path(tempfile.mkdtemp())
        eve = self.dossier / "eve.json"
        shutil.copy(RACINE / "tests" / "data" / "eve_alerts_sample.json", eve)
        c = Collecteur(eve, self.dossier / "t.db", RACINE / "docs" / "schema.sql")
        c.cycle()
        c.base.fermer()
        self.client = create_app(str(self.dossier / "t.db"), JETON).test_client()

    def tearDown(self):
        shutil.rmtree(self.dossier, ignore_errors=True)

    def test_page_servie_sans_jeton(self):
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/html", r.content_type)
        self.assertIn("CabinetShield", r.get_data(as_text=True))

    def test_fichiers_statiques_sans_jeton(self):
        for chemin, type_attendu in (("/ui/style.css", "text/css"),
                                     ("/ui/app.js", "javascript"),
                                     ("/ui/incidents.js", "javascript"),
                                     ("/ui/pages.js", "javascript"),
                                     ("/ui/plans-reponse.json", "json"),
                                     ("/ui/fonts/atkinson-hyperlegible-latin-400-normal.woff2", "font")):
            r = self.client.get(chemin)
            self.assertEqual(r.status_code, 200, chemin)
            self.assertIn(type_attendu, r.content_type, chemin)

    def test_les_donnees_restent_protegees(self):
        for url in ("/api/alerts", "/api/summary", "/api/alerts/1", "/api/sensors/status"):
            self.assertEqual(self.client.get(url).status_code, 401, url)

    def test_en_tetes_de_securite(self):
        for url in ("/", "/ui/app.js", "/api/health"):
            h = self.client.get(url).headers
            self.assertIn("script-src 'self'", h["Content-Security-Policy"], url)
            self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"], url)
            self.assertNotIn("unsafe-inline", h["Content-Security-Policy"], url)
            self.assertEqual(h["X-Content-Type-Options"], "nosniff", url)
            self.assertEqual(h["X-Frame-Options"], "DENY", url)
            self.assertEqual(h["Referrer-Policy"], "no-referrer", url)

    def test_reponses_api_non_mises_en_cache(self):
        r = self.client.get("/api/summary", headers={"Authorization": f"Bearer {JETON}"})
        self.assertEqual(r.headers["Cache-Control"], "no-store")
        self.assertEqual(self.client.get("/api/summary").headers["Cache-Control"], "no-store")  # 401 aussi

    def test_pas_de_sortie_du_dossier_web(self):
        for chemin in ("/ui/../docs/schema.sql", "/ui/%2e%2e/docs/schema.sql",
                       "/ui/..%2fdocs%2fschema.sql", "/ui/../api/app.py"):
            r = self.client.get(chemin)
            self.assertEqual(r.status_code, 404, chemin)
            self.assertNotIn("CREATE TABLE", r.get_data(as_text=True))

    def test_fichier_inconnu_en_json(self):
        r = self.client.get("/ui/inexistant.js")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.get_json()["erreur"], "introuvable")


SCRIPTS = sorted(f.name for f in WEB.glob("*.js"))


class TestReglesAntiXss(unittest.TestCase):
    """Garde-fous statiques : empêchent de réintroduire un affichage dangereux."""

    def test_scripts_sans_insertion_html(self):
        for script in SCRIPTS:
            with self.subTest(script):
                self.verifier_script(script)

    def verifier_script(self, script):
        code = (WEB / script).read_text(encoding="utf-8")
        code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)       # commentaires /* ... */
        code = re.sub(r"(?m)^\s*//.*$|\s//\s.*$", "", code)      # commentaires // ...
        for interdit in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                         "eval(", "new Function", "setTimeout(\""):
            self.assertFalse(interdit in code, f"{interdit} trouvé dans {script}")

    def test_index_sans_script_ni_style_en_ligne(self):
        page = (WEB / "index.html").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)", page), [])
        self.assertEqual(re.findall(r"<style", page), [])
        self.assertEqual(re.findall(r"\sstyle=", page), [])
        self.assertEqual(re.findall(r"\son[a-z]+=", page), [])

    def test_aucune_ressource_externe(self):
        for fichier in ("index.html", "style.css", *SCRIPTS):
            texte = (WEB / fichier).read_text(encoding="utf-8")
            self.assertEqual(re.findall(r"https?://", texte), [], fichier)


class TestCoherenceInterface(unittest.TestCase):
    """L'interface, la page HTML, le catalogue et les plans de réponse parlent de la même chose."""

    @classmethod
    def setUpClass(cls):
        cls.page = (WEB / "index.html").read_text(encoding="utf-8")
        cls.code = {s: (WEB / s).read_text(encoding="utf-8") for s in SCRIPTS}

    def test_tous_les_scripts_sont_charges(self):
        self.assertEqual(sorted(re.findall(r'src="/ui/([^"]+)"', self.page)), SCRIPTS)

    def test_identifiants_uniques_et_existants(self):
        ids = re.findall(r'\bid="([^"]+)"', self.page)
        self.assertEqual(len(ids), len(set(ids)), "identifiant en double dans index.html")
        # Créés par les scripts eux-mêmes : { id: "..." }
        crees = set(re.findall(r'\bid: "([^"]+)"', "".join(self.code.values())))
        for script, code in self.code.items():
            absents = set(re.findall(r'\$\("([^"]+)"\)', code)) - set(ids) - crees
            self.assertEqual(absents, set(), script)

    def test_chaque_onglet_a_sa_page(self):
        onglets = re.findall(r'<a href="#(\w+)" data-vue="(\w+)"', self.page)
        vues = set(re.findall(r'class="vue" data-vue="(\w+)"', self.page))
        self.assertTrue(onglets)
        for adresse, vue in onglets:
            self.assertEqual(adresse, vue)
            self.assertIn(vue, vues)
            self.assertIn(f"\n  {vue}: {{ charger:", self.code["app.js"])

    def test_scenarios_du_catalogue(self):
        bloc = self.code["app.js"].split("const SCENARIOS = {")[1].split("};")[0]
        self.assertEqual(dict(re.findall(r'(\w+): "([^"]+)"', bloc)),
                         {cle: s["libelle"] for cle, s in catalogue.SCENARIOS.items()})

    def test_plans_a_jour_et_complets(self):
        spec = importlib.util.spec_from_file_location("plans", RACINE / "scripts" / "generer-plans.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        texte = (WEB / "plans-reponse.json").read_text(encoding="utf-8")
        self.assertEqual(texte, module.generer(), "lancer python3 scripts/generer-plans.py")
        plans = json.loads(texte)["plans"]
        self.assertEqual(set(plans), set(catalogue.SCENARIOS))
        for cle, plan in plans.items():
            minutes = [a["minute"] for a in plan["actions"]]
            self.assertGreaterEqual(len(minutes), 3, cle)       # 2 premières actions + la suite
            self.assertEqual(minutes, sorted(minutes), cle)
            self.assertLessEqual(minutes[-1], 15, cle)
            self.assertTrue(plan["a_ne_pas_faire"] and plan["ensuite"], cle)
            self.assertTrue(all(a["qui"] and a["qui"] != "Idem" for a in plan["actions"]), cle)
            self.assertNotRegex(json.dumps(plan, ensure_ascii=False), r"\*\*|`")

    def test_impression_prevue(self):
        self.assertIn("@media print", (WEB / "style.css").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
