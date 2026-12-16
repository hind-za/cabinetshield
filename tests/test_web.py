"""Tests de l'interface web servie par l'API (en-têtes, accès sans jeton, règles anti-XSS)."""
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


class TestReglesAntiXss(unittest.TestCase):
    """Garde-fous statiques : empêchent de réintroduire un affichage dangereux."""

    def test_app_js_sans_insertion_html(self):
        code = (WEB / "app.js").read_text(encoding="utf-8")
        code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)       # commentaires /* ... */
        code = re.sub(r"(?m)^\s*//.*$|\s//\s.*$", "", code)      # commentaires // ...
        for interdit in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                         "eval(", "new Function", "setTimeout(\""):
            self.assertFalse(interdit in code, f"{interdit} trouvé dans app.js")

    def test_index_sans_script_ni_style_en_ligne(self):
        page = (WEB / "index.html").read_text(encoding="utf-8")
        self.assertEqual(re.findall(r"<script(?![^>]*\bsrc=)", page), [])
        self.assertEqual(re.findall(r"<style", page), [])
        self.assertEqual(re.findall(r"\sstyle=", page), [])
        self.assertEqual(re.findall(r"\son[a-z]+=", page), [])

    def test_aucune_ressource_externe(self):
        for fichier in ("index.html", "style.css", "app.js"):
            texte = (WEB / fichier).read_text(encoding="utf-8")
            self.assertEqual(re.findall(r"https?://", texte), [], fichier)


if __name__ == "__main__":
    unittest.main()
