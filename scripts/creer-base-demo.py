#!/usr/bin/env python3
"""Crée une base de démonstration (schéma v2) pour travailler sur l'interface sans Suricata.

    python3 scripts/creer-base-demo.py --db /tmp/demo.db
    CS_TOKEN=un-jeton-de-demo-assez-long CS_ANCRES=/tmp/demo.db.ancres python3 -m api --db /tmp/demo.db

Tout passe par le vrai code : le collecteur lit un eve.json, l'agent endpoint produit ses
alertes avec les mêmes fonctions, la corrélation crée les incidents, et les changements de
statut passent par l'API (donc par le journal d'audit chaîné). Rien n'est inséré « à la main ».

Un cabinet fictif, quatre histoires (heures relatives à maintenant) :
  1. Il y a 2 jours  : un appareil inconnu balaie le réseau        -> repérage, traité
  2. Il y a 5 heures : prise de contrôle SSH du poste d'accueil     -> réseau + agent, à examiner
  3. Il y a 40 min   : rançongiciel sur le poste du secrétariat     -> score 100, en cours
  4. Il y a 10 min   : l'échographe envoie des images vers Internet -> fuite, à examiner
Plus des alertes de remplissage (pagination) et des cas pièges pour l'affichage (XSS,
signature très longue, champs absents).
"""
import argparse
import json
import random
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

from collector import stockage  # noqa: E402
from collector.collecteur import Collecteur  # noqa: E402
from collector.correlation import Correlateur  # noqa: E402
from commun import journal  # noqa: E402
from endpoint import alertes as ep  # noqa: E402
from endpoint import integrite  # noqa: E402

MAINTENANT = datetime.now(timezone.utc)
JETON_DEMO = "jeton-de-demonstration-uniquement-0123456789"

# Le cabinet fictif (adresses de documentation : RFC 1918 pour l'intérieur, RFC 5737 dehors)
ACCUEIL = ("cabinet-accueil", "192.168.1.20")          # agent installé
SECRETARIAT = ("cabinet-secretariat", "192.168.1.30")  # agent installé
ECHOGRAPHE = "192.168.1.40"                             # appareil médical, pas d'agent
SERVEUR = "192.168.1.10"                                # serveur de fichiers
INCONNU = "192.168.1.66"                                # appareil branché par un visiteur
ATTAQUANT = "198.51.100.23"
DESTINATION_FUITE = "203.0.113.80"
DOSSIERS = "/srv/cabinet/dossiers"


def ts_eve(il_y_a_s):
    return (MAINTENANT - timedelta(seconds=il_y_a_s)).strftime("%Y-%m-%dT%H:%M:%S.000000+0000")


def ts(il_y_a_s):
    return (MAINTENANT - timedelta(seconds=il_y_a_s)).strftime("%Y-%m-%dT%H:%M:%SZ")


def evenement(il_y_a_s, sid, signature, categorie, severite, src, dest, port, src_port=40000):
    e = {"timestamp": ts_eve(il_y_a_s), "event_type": "alert", "proto": "TCP",
         "alert": {"signature_id": sid, "signature": signature, "category": categorie,
                   "severity": severite}}
    if src:
        e["src_ip"] = src
    if dest:
        e["dest_ip"] = dest
    if port is not None:
        e["dest_port"] = port
    e["src_port"] = src_port
    return e


def evenements_reseau():
    ev = []
    # 1. Repérage, il y a 2 jours : balayage de ports et pings depuis un appareil inconnu
    for i in range(15):
        ev.append(evenement(2 * 86400 + i * 20, 1000022, "CABINETSHIELD Balayage de ports",
                            "Attempted Reconnaissance", 2, INCONNU, f"192.168.1.{10 + i}", 445))
    for i in range(12):
        ev.append(evenement(2 * 86400 + 600 + i * 30, 1000001, "CABINETSHIELD Ping informatif",
                            "Not Suspicious Traffic", 3, INCONNU, f"192.168.1.{10 + i}", None))
    # 2. Prise de contrôle, il y a 5 heures : SSH depuis Internet vers le poste d'accueil
    for i in range(9):
        ev.append(evenement(5 * 3600 + i * 15, 1000016, "CABINETSHIELD SSH depuis Internet",
                            "Attempted Administrator Privilege Gain", 2, ATTAQUANT, ACCUEIL[1],
                            22, 50000 + i))
    # 3. Rançongiciel, il y a 40 minutes : le secrétariat parle SMBv1 et parcourt les partages
    ev.append(evenement(2400, 1000012, "CABINETSHIELD SMBv1", "Potentially Bad Traffic", 2,
                        SECRETARIAT[1], SERVEUR, 445))
    for i in range(6):
        ev.append(evenement(2350 - i * 5, 1000011, "CABINETSHIELD Parcours de partages SMB",
                            "Attempted Reconnaissance", 1, SECRETARIAT[1], f"192.168.1.{10 + i}", 445))
    # 4. Fuite, il y a 10 minutes : l'échographe envoie des images DICOM vers Internet
    for i in range(4):
        ev.append(evenement(600 - i * 60, 1000017, "CABINETSHIELD DICOM sortant",
                            "Potential Corporate Privacy Violation", 1, ECHOGRAPHE,
                            DESTINATION_FUITE, 104))
    ev.append(evenement(300, 1000021, "CABINETSHIELD Volume sortant", "Potentially Bad Traffic", 2,
                        ECHOGRAPHE, DESTINATION_FUITE, 104))

    # Remplissage (pagination) : règles externes sans scénario, pour ne pas noyer les incidents
    random.seed(7)
    categories = [("Potentially Bad Traffic", 2), ("Misc activity", 3), ("Catégorie inconnue", 3)]
    for n in range(24):
        cat, sev = categories[n % len(categories)]
        ev.append(evenement(random.randint(3600, 86400 * 6), 2100000 + n,
                            f"ET DEMO Activité réseau n°{n + 1}", cat, sev,
                            f"192.168.1.{50 + n % 8}", f"10.0.{n % 4}.{10 + n}",
                            random.choice([80, 443, 8080])))
    # Cas pièges pour l'affichage (à ne jamais interpréter comme du HTML)
    ev.append(evenement(30, 2999001, "<img src=x onerror=alert('xss')> <script>alert(1)</script>",
                        "Web Application Attack", 1, "192.168.1.77", SERVEUR, 8080))
    ev.append(evenement(45, 2999002, "Signature extrêmement longue " + "très-longue-" * 14,
                        None, 2, "192.168.1.78", SERVEUR, 443))
    ev.append(evenement(50, 2999003, "Alerte sans adresse de destination",
                        "Potentially Bad Traffic", None, "192.168.1.79", None, None))
    return ev


def alertes_endpoint(cle):
    """Les alertes que l'agent aurait écrites, construites avec ses propres fonctions."""
    def m(chemin):                       # nom de fichier patient masqué, comme l'agent
        return integrite.masquer(chemin, [DOSSIERS], cle)

    a = []
    # 2. Prise de contrôle du poste d'accueil
    nom = ACCUEIL[0]
    for i in range(7):
        a.append(ep.construire(9000010, nom, ATTAQUANT, ts(5 * 3600 - 60 - i * 10),
                               {"echecs": 5 + i, "fenetre_secondes": 120, "comptes": ["root", "admin"]},
                               src_ip=ATTAQUANT))
    a.append(ep.construire(9000011, nom, f"secretaire@{ATTAQUANT}", ts(5 * 3600 - 200),
                           {"compte": "secretaire", "methode": "password", "echecs_avant": 11},
                           src_ip=ATTAQUANT))
    a.append(ep.construire(9000015, nom, f"secretaire@{ATTAQUANT}", ts(5 * 3600 - 200),
                           {"compte": "secretaire", "methode": "password"}, src_ip=ATTAQUANT))
    a.append(ep.construire(9000008, nom, "/home/secretaire/.ssh/authorized_keys SHA256:Qx7vJ3kM9...",
                           ts(5 * 3600 - 320),
                           {"fichier": "/home/secretaire/.ssh/authorized_keys",
                            "empreinte": "SHA256:Qx7vJ3kM9pZr2LwT8yHn4cFdA1sEoU6bVgXiN5mKjqY",
                            "commentaire": "root@kali", "programme": "/usr/bin/bash",
                            "utilisateur": "secretaire"}))
    a.append(ep.construire(9000018, nom, "/etc/cron.d/maj-systeme", ts(5 * 3600 - 420),
                           {"nature": "cree", "programme": "/usr/bin/sudo", "utilisateur": "root"}))
    # 3. Rançongiciel sur le secrétariat : service arrêté, appât, puis chiffrement massif
    nom = SECRETARIAT[0]
    a.append(ep.construire(9000017, nom, "suricata.service", ts(2300), {"service": "suricata.service"}))
    appat = f"{DOSSIERS}/!000_Comptabilite_patients_2026.xlsx"
    a.append(ep.construire(9000001, nom, appat, ts(2280),
                           {"sha256_avant": "4f1c0a8e…", "sha256_apres": "e93b77d2…",
                            "entropie_avant": 3.9, "entropie_apres": 8.0,
                            "taille_avant": 18432, "taille_apres": 18448,
                            "programme": "/tmp/.x/svc", "utilisateur": "secretaire"}))
    patients = [f"{DOSSIERS}/2026/P{n:04d} {nom_}/compte-rendu.odt"
                for n, nom_ in enumerate(["ALAOUI Samira", "BENNANI Karim", "CHRAIBI Nadia",
                                          "DAOUDI Youssef", "EL IDRISSI Leila"] * 9)]
    a.append(ep.construire(9000004, nom, DOSSIERS, ts(2270),
                           {"fichiers": 20, "fenetre_secondes": 60,
                            "exemples": [m(p) for p in patients[:5]]}))
    for i, p in enumerate(patients):
        a.append(ep.construire(9000005, nom, DOSSIERS, ts(2265 - i),
                               {"dernier_fichier": m(p), "entropie_avant": 4.6, "entropie_apres": 8.0}))
        a.append(ep.construire(9000006, nom, DOSSIERS, ts(2265 - i),
                               {"type": "extension", "dernier_fichier": m(p + ".lockbit"),
                                "indice": ".lockbit"}))
    a.append(ep.construire(9000006, nom, DOSSIERS, ts(2200),
                           {"type": "note", "dernier_fichier": m(f"{DOSSIERS}/RESTORE-MY-FILES.txt"),
                            "indice": "nom de note de rançon"}))
    return a


def capteurs(conn):
    """État des capteurs : l'agent du secrétariat fonctionne, auditd n'est pas installé."""
    lignes = [
        ("endpoint.fichiers", "Fichiers (cabinet-secretariat)", 0, None, None,
         {"mode": "inotify", "dossiers_surveilles": 214, "fichiers_reference": 1873, "appats": 3}),
        ("endpoint.authentification", "Connexions (cabinet-secretariat)", 0, None, None,
         {"source": "journald"}),
        ("endpoint.auditd", "Attribution (auditd)", 1, "audit.log introuvable : auditd n'est pas installé",
         ts(120), {"actif": False}),
    ]
    for nom, libelle, erreurs, err, err_le, info in lignes:
        conn.execute("INSERT OR REPLACE INTO capteurs (nom, libelle, dernier_cycle, erreurs, "
                     "derniere_erreur, derniere_erreur_le, info) VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (nom, libelle, ts(3), erreurs, err, err_le, json.dumps(info, ensure_ascii=False)))


def statuts_par_l_api(chemin, cle, ancres):
    """Comme le ferait le personnel du cabinet dans l'interface : chaque action est journalisée."""
    from api.app import create_app
    client = create_app(str(chemin), JETON_DEMO, cle=cle, chemin_ancres=ancres).test_client()
    auth = {"Authorization": f"Bearer {JETON_DEMO}"}
    incidents = client.get("/api/incidents?page_size=100", headers=auth).get_json()["incidents"]
    par_scenario = {(i["scenario"], i["appareil"]): i["id"] for i in incidents}

    def statut(scenario, appareil, valeur):
        r = client.patch(f"/api/incidents/{par_scenario[(scenario, appareil)]}/statut",
                         headers=auth, json={"statut": valeur})
        assert r.status_code == 200, r.get_json()

    statut("reconnaissance", INCONNU, "traitee")
    statut("ransomware", SECRETARIAT[0], "en_cours")
    client.get("/api/alerts")                                     # sans jeton : refus journalisé
    client.get("/api/alerts", headers={"Authorization": "Bearer mauvais-jeton"})
    return len(incidents)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--db", required=True)
    p.add_argument("--ancres", help="fichier d'ancres du journal (défaut : <db>.ancres)")
    args = p.parse_args()
    chemin = Path(args.db)
    ancres = Path(args.ancres or f"{chemin}.ancres")
    if chemin.exists():
        sys.exit(f"{chemin} existe déjà : supprimez-le ou choisissez un autre nom.")
    if ancres.exists():
        ancres.unlink()                  # d'une ancienne base : ne correspondrait plus
    cle = journal.charger_cle()          # la même que celle de l'API lancée ensuite

    # Réseau : le vrai collecteur lit un vrai eve.json
    eve = Path(tempfile.mkdtemp()) / "eve.json"
    eve.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in evenements_reseau()) + "\n",
                   encoding="utf-8")
    c = Collecteur(eve, chemin, RACINE / "docs" / "schema.sql")
    stats = c.cycle()
    conn = c.base.conn

    # Endpoint : les deux agents publient leurs adresses, puis leurs alertes
    for nom, ip in (ACCUEIL, SECRETARIAT):
        conn.execute("INSERT OR REPLACE INTO etat_interne VALUES (?, ?)", (f"alias:{ip}", nom))
        journal.ecrire(conn, "endpoint", "agent_demarre", None, f"{nom} ({ip})")
    n_endpoint = 0
    for a in alertes_endpoint(cle[0]):
        stockage.enregistrer_alerte(conn, a)
        n_endpoint += 1
    capteurs(conn)
    conn.commit()

    Correlateur(conn).cycle()
    conn.commit()
    journal.ancrer(conn, ancres)
    c.base.fermer()

    n_incidents = statuts_par_l_api(chemin, cle, ancres)
    print(f"Base de démonstration v2 créée : {chemin}")
    print(f"  {stats['creees']} alertes réseau, {n_endpoint} événements endpoint, "
          f"{n_incidents} incidents ; journal chaîné (mode {cle[1]}), ancres : {ancres}")
    print(f"  CS_TOKEN={JETON_DEMO} CS_ANCRES={ancres} python3 -m api --db {chemin}")


if __name__ == "__main__":
    main()
