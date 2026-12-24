"""API REST CabinetShield, version 2 (voir docs/api.md et docs/contrat-s5.md).

Sécurité :
- jeton obligatoire (Authorization: Bearer ...) sur tout sauf /api/health, comparé en temps constant ;
- requêtes SQL toujours paramétrées (aucune valeur du client n'est concaténée dans le SQL) ;
- messages d'erreur sobres : jamais de trace Python ni de chemin renvoyé au client ;
- le jeton n'est jamais écrit dans les logs ni dans admin_log ;
- chaque action d'écriture est inscrite dans le journal d'audit chaîné (commun/journal.py).
"""
import hmac
import ipaddress
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, g, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from collector.correlation import alias_appareils
from commun import base as cbase
from commun import catalogue
from commun import journal

DOSSIER_WEB = Path(__file__).resolve().parent.parent / "web"
ANCRES_PAR_DEFAUT = Path("/var/lib/cabinetshield/ancres-journal.log")

# Politique de contenu : l'interface n'a besoin que de ses propres fichiers. Aucun script ni
# style en ligne, aucune ressource externe, pas d'intégration dans une autre page.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
       "img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'")
# Points d'entrée accessibles sans jeton : la page et ses fichiers (qui ne contiennent aucune
# donnée) et la vérification de santé. Toutes les données passent par /api avec le jeton.
SANS_JETON = ("health", "index", "static")

GRAVITES = catalogue.GRAVITES
STATUTS = ("a_examiner", "en_cours", "traitee")
SOURCES = ("reseau", "endpoint")
PAGE_SIZE_DEFAUT, PAGE_SIZE_MAX = 20, 100
CHAMPS_LISTE = ("id", "signature", "signature_id", "titre", "gravite", "statut", "compteur", "source",
                "appareil", "src_ip", "dest_ip", "dest_port", "scenario", "mitre_id",
                "incident_id", "premiere_vue", "derniere_vue")
CHAMPS_INCIDENT = ("id", "titre", "scenario", "appareil", "statut", "score", "gravite",
                   "nb_alertes", "premiere_vue", "derniere_vue")
DUREE_ETAT_ERREUR = timedelta(minutes=5)


def maintenant_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _age(texte):
    return datetime.now(timezone.utc) - datetime.strptime(
        texte, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


class ErreurAPI(Exception):
    def __init__(self, code_http, erreur, detail):
        self.code_http, self.erreur, self.detail = code_http, erreur, detail


def date_vers_utc(texte, nom):
    """'2026-10-26' ou '2026-10-26T12:00:00Z' -> '2026-10-26T12:00:00Z' (UTC)."""
    try:
        dt = datetime.fromisoformat(texte.replace("Z", "+00:00"))
    except ValueError:
        raise ErreurAPI(400, "parametre_invalide",
                        f"'{nom}' doit être une date ISO 8601 (ex. 2026-10-26T12:00:00Z)")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def entier_borne(texte, nom, defaut, minimum, maximum):
    if texte is None:
        return defaut
    try:
        n = int(texte)
    except ValueError:
        raise ErreurAPI(400, "parametre_invalide", f"'{nom}' doit être un entier")
    if not minimum <= n <= maximum:
        raise ErreurAPI(400, "parametre_invalide",
                        f"'{nom}' doit être compris entre {minimum} et {maximum}")
    return n


def valeur_parmi(texte, nom, valeurs):
    if texte not in valeurs:
        raise ErreurAPI(400, "parametre_invalide", f"'{nom}' doit valoir " + "|".join(valeurs))
    return texte


_COMPTE = re.compile(r"[A-Za-z0-9._@-]{1,64}")
# Champs de details (JSON) où l'agent écrit un nom de compte : authentification (compte),
# attribution auditd (utilisateur = compte de connexion d'origine, compte_effectif).
CHAMPS_COMPTE = ("compte", "utilisateur", "compte_effectif", "en_tant_que")


def adresse_ip(texte, nom):
    try:
        return str(ipaddress.ip_address(texte.strip()))
    except ValueError:
        raise ErreurAPI(400, "parametre_invalide", f"'{nom}' doit être une adresse IP")


def nom_compte(texte, nom):
    if not _COMPTE.fullmatch(texte or ""):
        raise ErreurAPI(400, "parametre_invalide",
                        f"'{nom}' doit être un nom de compte (lettres, chiffres, . _ @ -)")
    return texte


def _json(texte, defaut=None):
    if not texte:
        return defaut
    try:
        return json.loads(texte)
    except ValueError:
        return defaut


def etat_capteur(dernier_cycle, erreurs, derniere_erreur_le, delai):
    """actif | erreur | indisponible.

    « erreur » ne dure que 5 minutes après la dernière erreur : avant la version 2, une seule
    ligne illisible laissait le capteur en erreur pour toujours (point ouvert de la S4).
    Sans date d'erreur (base de version 1), on garde l'ancien comportement.
    """
    if not dernier_cycle or _age(dernier_cycle) > timedelta(seconds=delai):
        return "indisponible"
    if erreurs and (derniere_erreur_le is None or _age(derniere_erreur_le) <= DUREE_ETAT_ERREUR):
        return "erreur"
    return "actif"


def create_app(chemin_db, jeton, delai_indisponible=30, dossier_web=None, cle=None,
               chemin_ancres=None):
    """delai_indisponible : secondes sans signal de vie d'un capteur avant « indisponible ».
    cle : (octets, mode) du journal ; par défaut journal.charger_cle()."""
    if not jeton or len(jeton) < 16:
        raise ValueError("jeton absent ou trop court (16 caractères minimum)")
    jeton_octets = jeton.encode("utf-8")
    dossier_web = Path(dossier_web) if dossier_web else DOSSIER_WEB
    cle = cle or journal.charger_cle()
    chemin_ancres = Path(chemin_ancres or os.environ.get("CS_ANCRES") or ANCRES_PAR_DEFAUT)

    app = Flask(__name__, static_folder=str(dossier_web), static_url_path="/ui")
    app.json.ensure_ascii = False       # accents lisibles dans le JSON
    app.json.sort_keys = False

    # --- base de données : une connexion par requête --------------------
    def db():
        if "db" not in g:
            if not Path(chemin_db).exists():
                raise sqlite3.OperationalError("base absente")
            # L'API ne crée ni ne migre jamais la base : c'est le rôle du collecteur.
            g.db = cbase.ouvrir(chemin_db, "api", cle=cle, creer=False)
        return g.db

    @app.teardown_appcontext
    def fermer(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    def journaliser(action, alerte_id=None, detail=None):
        cbase.journaliser(db(), action, alerte_id, detail)
        db().commit()

    # --- authentification ------------------------------------------------
    @app.before_request
    def verifier_jeton():
        if request.endpoint in SANS_JETON or request.endpoint is None:
            return None
        entete = request.headers.get("Authorization", "")
        schema, _, valeur = entete.partition(" ")
        if schema.lower() == "bearer" and hmac.compare_digest(valeur.strip().encode("utf-8"),
                                                              jeton_octets):
            return None
        try:
            journaliser("connexion_refusee", None, f"{request.method} {request.path}")
        except sqlite3.Error:
            pass
        raise ErreurAPI(401, "non_authentifie", "Jeton absent ou invalide.")

    @app.after_request
    def en_tetes_securite(reponse):
        reponse.headers["Content-Security-Policy"] = CSP
        reponse.headers["X-Content-Type-Options"] = "nosniff"
        reponse.headers["Referrer-Policy"] = "no-referrer"
        reponse.headers["X-Frame-Options"] = "DENY"
        if request.path.startswith("/api"):
            reponse.headers["Cache-Control"] = "no-store"   # les alertes ne restent pas en cache
        return reponse

    @app.get("/")
    def index():
        return send_from_directory(str(dossier_web), "index.html")

    # --- erreurs : toujours {"erreur", "detail"} --------------------------
    @app.errorhandler(ErreurAPI)
    def erreur_api(e):
        rep = jsonify({"erreur": e.erreur, "detail": e.detail})
        rep.status_code = e.code_http
        if e.code_http == 401:
            rep.headers["WWW-Authenticate"] = "Bearer"
        return rep

    @app.errorhandler(404)
    def non_trouve(_e):
        return jsonify({"erreur": "introuvable", "detail": "Ressource inconnue."}), 404

    @app.errorhandler(405)
    def methode(_e):
        return jsonify({"erreur": "methode_non_autorisee", "detail": "Méthode non autorisée."}), 405

    @app.errorhandler(sqlite3.Error)
    def erreur_base(_e):
        return jsonify({"erreur": "base_indisponible",
                        "detail": "La base de données est momentanément indisponible."}), 503

    @app.errorhandler(Exception)
    def erreur_interne(e):
        if isinstance(e, HTTPException):                       # 400, 413, 415... : pas une panne
            return jsonify({"erreur": "requete_invalide", "detail": e.name}), e.code
        app.logger.exception("erreur interne")
        return jsonify({"erreur": "erreur_interne", "detail": "Erreur interne."}), 500

    def pagination():
        a = request.args
        return (entier_borne(a.get("page"), "page", 1, 1, 10**9),
                entier_borne(a.get("page_size"), "page_size", PAGE_SIZE_DEFAUT, 1, PAGE_SIZE_MAX))

    def corps_statut():
        corps = request.get_json(silent=True)
        if not isinstance(corps, dict) or "statut" not in corps:
            raise ErreurAPI(400, "corps_invalide", 'Corps JSON attendu : {"statut": "..."}')
        nouveau = corps["statut"]
        if not isinstance(nouveau, str) or nouveau not in STATUTS:
            raise ErreurAPI(400, "statut_invalide", "'statut' doit valoir " + "|".join(STATUTS))
        return nouveau

    # --- santé, résumé, capteurs ----------------------------------------------
    @app.get("/api/health")
    def health():
        try:
            version = db().execute("SELECT MAX(version) FROM schema_meta").fetchone()[0]
        except sqlite3.Error:
            return jsonify({"erreur": "base_indisponible",
                            "detail": "L'API ne peut pas lire la base."}), 503
        return jsonify({"statut": "ok", "version_schema": version})

    @app.get("/api/summary")
    def summary():
        par_gravite = dict.fromkeys(GRAVITES, 0)
        par_statut = dict.fromkeys(STATUTS, 0)
        for r in db().execute("SELECT gravite, COUNT(*) AS n FROM alerts GROUP BY gravite"):
            par_gravite[r["gravite"]] = r["n"]
        for r in db().execute("SELECT statut, COUNT(*) AS n FROM alerts GROUP BY statut"):
            par_statut[r["statut"]] = r["n"]
        total, derniere = db().execute("SELECT COUNT(*), MAX(derniere_vue) FROM alerts").fetchone()
        ouverts = db().execute("SELECT COUNT(*), MAX(score) FROM incidents "
                               "WHERE statut != 'traitee'").fetchone()
        return jsonify({"total": total, "par_gravite": par_gravite, "par_statut": par_statut,
                        "derniere_alerte": derniere,
                        "incidents_ouverts": ouverts[0], "score_max": ouverts[1] or 0})

    @app.get("/api/sensors/status")
    def sensors_status():
        """Champs de premier niveau : capteur réseau (inchangés depuis la v1).
        « capteurs » : tous les capteurs, réseau compris (v2)."""
        e = db().execute("SELECT * FROM collector_state WHERE id = 1").fetchone()
        if e is None:
            etat, cycle, evt, nb, derniere, derniere_le = "indisponible", None, None, 0, None, None
        else:
            cycle, evt = e["dernier_cycle"], e["dernier_evenement"]
            nb, derniere = e["erreurs_lecture"], e["derniere_erreur"]
            derniere_le = e["derniere_erreur_le"]
            etat = etat_capteur(cycle, nb, derniere_le, delai_indisponible)
        capteurs = [{"nom": "reseau.suricata", "libelle": "Capteur réseau (Suricata)",
                     "etat": etat, "dernier_cycle": cycle, "erreurs": nb,
                     "derniere_erreur": derniere, "info": {"dernier_evenement": evt}}]
        for c in db().execute("SELECT * FROM capteurs ORDER BY nom"):
            capteurs.append({"nom": c["nom"], "libelle": c["libelle"],
                             "etat": etat_capteur(c["dernier_cycle"], c["erreurs"],
                                                  c["derniere_erreur_le"], delai_indisponible),
                             "dernier_cycle": c["dernier_cycle"], "erreurs": c["erreurs"],
                             "derniere_erreur": c["derniere_erreur"], "info": _json(c["info"], {})})
        return jsonify({"etat": etat, "dernier_cycle": cycle, "dernier_evenement": evt,
                        "erreurs_lecture": nb, "derniere_erreur": derniere,
                        "capteurs": capteurs})

    # --- alertes ------------------------------------------------------------
    @app.get("/api/alerts")
    def liste_alertes():
        a = request.args
        page, taille = pagination()
        conditions, params = [], []
        for nom, colonne, valeurs in (("gravite", "gravite", GRAVITES),
                                      ("statut", "statut", STATUTS),
                                      ("source", "source", SOURCES),
                                      ("scenario", "scenario", tuple(catalogue.SCENARIOS))):
            if a.get(nom) is not None:
                conditions.append(f"{colonne} = ?")
                params.append(valeur_parmi(a[nom], nom, valeurs))
        if a.get("incident") is not None:
            conditions.append("incident_id = ?")
            params.append(entier_borne(a["incident"], "incident", None, 1, 10**12))
        if a.get("depuis") is not None:
            conditions.append("derniere_vue >= ?")
            params.append(date_vers_utc(a["depuis"], "depuis"))
        if a.get("jusqua") is not None:
            conditions.append("derniere_vue <= ?")
            params.append(date_vers_utc(a["jusqua"], "jusqua"))
        # Droit d'accès (loi 09-08, art. 7) : toutes les alertes qui concernent une adresse
        # ou un compte du personnel. Chaque recherche est tracée dans le journal d'audit.
        recherche = []
        if a.get("ip") is not None:
            ip = adresse_ip(a["ip"], "ip")
            conditions.append("(src_ip = ? OR dest_ip = ? OR appareil = ?)")
            params += [ip, ip, ip]
            recherche.append(f"ip={ip}")
        if a.get("compte") is not None:
            compte = nom_compte(a["compte"], "compte")
            conditions.append("(json_valid(details) AND (" + " OR ".join(
                f"json_extract(details, '$.{c}') = ?" for c in CHAMPS_COMPTE) + "))")
            params += [compte] * len(CHAMPS_COMPTE)
            recherche.append(f"compte={compte}")
        # Les fragments SQL ci-dessus sont des constantes ; les valeurs passent par « ? ».
        where = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        if recherche:
            journaliser("recherche_personne", None, " ".join(recherche))
        total = db().execute(f"SELECT COUNT(*) FROM alerts{where}", params).fetchone()[0]
        lignes = db().execute(
            f"SELECT {', '.join(CHAMPS_LISTE)} FROM alerts{where} "
            "ORDER BY derniere_vue DESC, id DESC LIMIT ? OFFSET ?",
            params + [taille, (page - 1) * taille],
        ).fetchall()
        return jsonify({"page": page, "page_size": taille, "total": total,
                        "alertes": [dict(r) for r in lignes]})

    def alerte_complete(alerte_id):
        ligne = db().execute("SELECT * FROM alerts WHERE id = ?", (alerte_id,)).fetchone()
        if ligne is None:
            raise ErreurAPI(404, "introuvable", f"Alerte {alerte_id} inconnue.")
        a = dict(ligne)
        a["details"] = _json(a.get("details"))
        a["mitre_nom"] = catalogue.libelle_technique(a.get("mitre_id"))
        a["tactique_libelle"] = catalogue.TACTIQUES.get(a.get("tactique"), (None, None))[1]
        return a

    @app.get("/api/alerts/<int:alerte_id>")
    def detail_alerte(alerte_id):
        return jsonify(alerte_complete(alerte_id))

    @app.patch("/api/alerts/<int:alerte_id>/statut")
    def changer_statut(alerte_id):
        nouveau = corps_statut()
        ancien = alerte_complete(alerte_id)["statut"]          # 404 si inconnue
        db().execute("UPDATE alerts SET statut = ?, maj_le = ? WHERE id = ?",
                     (nouveau, maintenant_utc(), alerte_id))
        cbase.journaliser(db(), "changement_statut", alerte_id, f"{ancien} -> {nouveau}")
        db().commit()                                           # statut + journal ensemble
        return jsonify(alerte_complete(alerte_id))

    # --- incidents (v2) ---------------------------------------------------------
    @app.get("/api/incidents")
    def liste_incidents():
        a = request.args
        page, taille = pagination()
        conditions, params = [], []
        for nom, valeurs in (("statut", STATUTS), ("gravite", GRAVITES),
                             ("scenario", tuple(catalogue.SCENARIOS))):
            if a.get(nom) is not None:
                conditions.append(f"{nom} = ?")
                params.append(valeur_parmi(a[nom], nom, valeurs))
        if a.get("ouverts") == "1":
            conditions.append("statut != 'traitee'")
        if a.get("appareil") is not None:
            conditions.append("appareil = ?")
            params.append(a["appareil"][:100])
        tri = valeur_parmi(a.get("tri", "recent"), "tri", ("recent", "score"))
        ordre = ("score DESC, derniere_vue DESC" if tri == "score"
                 else "derniere_vue DESC, id DESC")
        where = (" WHERE " + " AND ".join(conditions)) if conditions else ""
        total = db().execute(f"SELECT COUNT(*) FROM incidents{where}", params).fetchone()[0]
        lignes = db().execute(
            f"SELECT {', '.join(CHAMPS_INCIDENT)} FROM incidents{where} ORDER BY {ordre} "
            "LIMIT ? OFFSET ?", params + [taille, (page - 1) * taille]).fetchall()
        incidents = []
        for r in lignes:
            d = dict(r)
            d["scenario_libelle"] = catalogue.SCENARIOS.get(d["scenario"], {}).get("libelle")
            incidents.append(d)
        return jsonify({"page": page, "page_size": taille, "total": total,
                        "incidents": incidents})

    def incident_complet(incident_id):
        ligne = db().execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        if ligne is None:
            raise ErreurAPI(404, "introuvable", f"Incident {incident_id} inconnu.")
        i = dict(ligne)
        sc = catalogue.SCENARIOS.get(i["scenario"], {})
        i["scenario_libelle"], i["scenario_description"] = sc.get("libelle"), sc.get("description")
        i["score_detail"] = _json(i["score_detail"], [])
        i["etapes"] = _json(i["etapes"], [])
        i["alertes"] = [dict(r) for r in db().execute(
            f"""SELECT {', '.join('a.' + c for c in CHAMPS_LISTE)}, a.tactique
                FROM incident_alertes ia JOIN alerts a ON a.id = ia.alerte_id
                WHERE ia.incident_id = ? ORDER BY a.premiere_vue, a.id""", (incident_id,))]
        return i

    @app.get("/api/incidents/<int:incident_id>")
    def detail_incident(incident_id):
        return jsonify(incident_complet(incident_id))

    @app.patch("/api/incidents/<int:incident_id>/statut")
    def changer_statut_incident(incident_id):
        """Le statut d'un incident s'applique à ses alertes actuelles (en une transaction)."""
        nouveau = corps_statut()
        ancien = incident_complet(incident_id)["statut"]
        maintenant = maintenant_utc()
        db().execute("UPDATE incidents SET statut = ?, maj_le = ? WHERE id = ?",
                     (nouveau, maintenant, incident_id))
        n = db().execute("UPDATE alerts SET statut = ?, maj_le = ? WHERE incident_id = ? "
                         "AND statut != ?", (nouveau, maintenant, incident_id, nouveau)).rowcount
        cbase.journaliser(db(), "changement_statut_incident", None,
                          f"incident {incident_id} : {ancien} -> {nouveau} ({n} alerte(s))")
        db().commit()
        return jsonify(incident_complet(incident_id))

    # --- appareils, couverture, journal (v2) --------------------------------------
    @app.get("/api/appareils")
    def appareils():
        """Score de risque par appareil : le plus fort score de ses incidents ouverts."""
        resultat = {}
        alias = alias_appareils(db())
        for r in db().execute(
                """SELECT appareil, COUNT(*) AS n, MAX(score) AS score, MAX(derniere_vue) AS dv,
                          GROUP_CONCAT(DISTINCT scenario) AS scenarios
                   FROM incidents WHERE statut != 'traitee' GROUP BY appareil"""):
            resultat[r["appareil"]] = {"appareil": r["appareil"], "score_risque": r["score"],
                                       "incidents_ouverts": r["n"], "alertes_ouvertes": 0,
                                       "scenarios": sorted((r["scenarios"] or "").split(",")),
                                       "derniere_vue": r["dv"]}
        for r in db().execute(
                """SELECT appareil, COUNT(*) AS n, MAX(derniere_vue) AS dv, MAX(source) AS src
                   FROM alerts WHERE statut != 'traitee' AND appareil IS NOT NULL
                   GROUP BY appareil"""):
            nom = alias.get(r["appareil"], r["appareil"])     # IP -> nom de l'appareil
            d = resultat.setdefault(nom, {
                "appareil": nom, "score_risque": 0, "incidents_ouverts": 0,
                "scenarios": [], "derniere_vue": r["dv"], "alertes_ouvertes": 0})
            d["alertes_ouvertes"] += r["n"]
            d["derniere_vue"] = max(d["derniere_vue"] or "", r["dv"] or "") or None
        for d in resultat.values():
            d["adresses"] = sorted(ip for ip, nom in alias.items() if nom == d["appareil"])
            d["niveau"] = ("eleve" if d["score_risque"] >= 70 else "moyen" if d["score_risque"] >= 40
                           else "faible" if d["score_risque"] >= 15 else "informatif")
        liste = sorted(resultat.values(), key=lambda d: (-d["score_risque"],
                                                         -d["alertes_ouvertes"], d["appareil"]))
        return jsonify({"appareils": liste})

    @app.get("/api/couverture")
    def couverture():
        """Ce que CabinetShield détecte (et ne détecte pas), avec les détections réellement
        observées sur les 30 derniers jours."""
        c = catalogue.couverture()
        limite = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
        vues = {r[0]: (r[1], r[2]) for r in db().execute(
            "SELECT signature_id, SUM(compteur), MAX(derniere_vue) FROM alerts "
            "WHERE derniere_vue >= ? AND signature_id IS NOT NULL GROUP BY signature_id",
            (limite,))}
        for sc in c["scenarios"]:
            for e in sc["etapes"]:
                for d in e["detections"]:
                    n, dv = vues.get(d["signature_id"], (0, None))
                    d["vue_30j"], d["derniere_vue"] = n, dv
        c["totaux"] = {"detections": len(catalogue.SIGNATURES),
                       "reseau": sum(r.source == "reseau" for r in catalogue.SIGNATURES.values()),
                       "endpoint": sum(r.source == "endpoint"
                                       for r in catalogue.SIGNATURES.values()),
                       "techniques": len({r.mitre for r in catalogue.SIGNATURES.values()})}
        return jsonify(c)

    @app.get("/api/journal/verification")
    def verification_journal():
        """Intégrité du journal d'audit (chaînage, puis ancres). Lecture seule."""
        r = journal.verifier(db(), cle[0], cle[1], chemin_ancres)
        r.pop("derniere_id", None)
        return jsonify(r)

    @app.get("/api/journal")
    def lire_journal():
        page, taille = pagination()
        a = request.args
        where, params = "", []
        if a.get("contient") is not None:
            # ex. une adresse IP ou un compte, pour une demande d'accès (tracée elle aussi)
            texte = a["contient"].strip()
            if not 1 <= len(texte) <= 64:
                raise ErreurAPI(400, "parametre_invalide",
                                "'contient' doit faire entre 1 et 64 caractères")
            motif = texte.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            where, params = " WHERE detail LIKE ? ESCAPE '\\'", [f"%{motif}%"]
        total = db().execute(f"SELECT COUNT(*) FROM admin_log{where}", params).fetchone()[0]
        lignes = db().execute(
            "SELECT id, horodatage, acteur, action, alerte_id, detail, empreinte FROM admin_log"
            f"{where} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [taille, (page - 1) * taille]).fetchall()
        if where:          # tracé après la lecture : la recherche ne se trouve pas elle-même
            journaliser("recherche_personne", None, f"journal contient={texte}")
        return jsonify({"page": page, "page_size": taille, "total": total,
                        "entrees": [dict(r) for r in lignes]})

    return app
