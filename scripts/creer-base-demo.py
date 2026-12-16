#!/usr/bin/env python3
"""Crée une base de démonstration pour travailler sur l'interface sans Suricata.

    python3 scripts/creer-base-demo.py --db /tmp/demo.db
    CS_TOKEN=un-jeton-de-demo-assez-long python3 -m api --db /tmp/demo.db

La base passe par le vrai collecteur : mêmes règles de gravité, mêmes explications,
mêmes dates UTC que sur l'appareil. Elle contient volontairement des cas difficiles
(texte piégé, champs absents, très longue signature) pour tester l'affichage.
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

from collector.collecteur import Collecteur  # noqa: E402


def evenement(il_y_a_s, sid, signature, categorie, severite, src, dest, port, src_port=40000):
    t = datetime.now(timezone.utc) - timedelta(seconds=il_y_a_s)
    e = {"timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.000000+0000"), "event_type": "alert",
         "proto": "TCP", "alert": {"signature_id": sid, "signature": signature,
                                    "category": categorie, "severity": severite}}
    if src: e["src_ip"] = src
    if dest: e["dest_ip"] = dest
    if port is not None: e["dest_port"] = port
    e["src_port"] = src_port
    return e


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True)
    args = p.parse_args()
    random.seed(7)

    events = []
    # Les trois règles de test du projet, répétées à des moments différents
    for i in range(6):
        events.append(evenement(90 + i * 40, 1000002, "CABINETSHIELD TEST Tentatives SSH repetees",
                                "Attempted Information Leak", 2, "192.168.1.45", "192.168.1.10", 22, 40000 + i))
    for i in range(3):
        events.append(evenement(3600 * 5 + i * 60, 1000003, "CABINETSHIELD TEST Connexion sortante suspecte",
                                "A Network Trojan was detected", 1, "192.168.1.30", "203.0.113.50", 4444))
    for i in range(12):
        events.append(evenement(86400 * 2 + i * 30, 1000001, "CABINETSHIELD TEST Ping informatif",
                                "Not Suspicious Traffic", 3, "192.168.1.20", "192.168.1.10", None))
    # Cas variés pour remplir la liste (pagination) : postes et ports différents
    categories = [("Attempted Reconnaissance", 2), ("Detection of a Network Scan", 3),
                  ("Potentially Bad Traffic", 2), ("Web Application Attack", 1), ("Catégorie inconnue", 3)]
    for n in range(28):
        cat, sev = categories[n % len(categories)]
        events.append(evenement(random.randint(300, 86400 * 6), 2100000 + n, f"ET DEMO Activité réseau n°{n + 1}",
                                cat, sev, f"192.168.1.{50 + n % 20}", f"10.0.{n % 4}.{10 + n}", random.choice([80, 443, 445, 3389])))
    # Cas difficiles pour l'affichage
    events.append(evenement(30, 2999001, "<img src=x onerror=alert('xss')> <script>alert(1)</script>",
                            "Web Application Attack", 1, "192.168.1.77", "192.168.1.10", 8080))
    events.append(evenement(45, 2999002, "Signature extrêmement longue " + "très-longue-" * 14,
                            None, 2, "192.168.1.78", "192.168.1.10", 443))
    events.append(evenement(50, 2999003, "Alerte sans adresse de destination", "Potentially Bad Traffic",
                            None, "192.168.1.79", None, None))

    dossier = Path(tempfile.mkdtemp())
    eve = dossier / "eve.json"
    eve.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n", encoding="utf-8")

    chemin = Path(args.db)
    if chemin.exists():
        sys.exit(f"{chemin} existe déjà : supprimez-le ou choisissez un autre nom.")
    c = Collecteur(eve, chemin, RACINE / "docs" / "schema.sql")
    stats = c.cycle()
    # Quelques statuts variés
    c.base.conn.execute("UPDATE alerts SET statut = 'traitee' WHERE signature_id = 1000001")
    c.base.conn.execute("UPDATE alerts SET statut = 'en_cours' WHERE signature_id IN (2100003, 2100007)")
    c.base.conn.commit()
    c.base.fermer()
    print(f"Base de démonstration créée : {chemin}  ({stats['creees']} alertes)")


if __name__ == "__main__":
    main()
