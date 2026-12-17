"""Lancement :

    python3 -m siem --db /var/lib/cabinetshield/cabinetshield.db --destination tcp://10.0.0.5:514
    python3 -m siem ... --test            # envoie un message de test et s'arrête
    python3 -m siem ... --une-fois        # un seul passage
"""
import argparse
import logging
import os
import signal
import sys
import threading
from pathlib import Path

from .export import Destination, Export


def main():
    p = argparse.ArgumentParser(description="CabinetShield : export CEF/syslog vers un SIEM")
    p.add_argument("--db", default=os.environ.get("CS_DB"), required=not os.environ.get("CS_DB"))
    p.add_argument("--destination", default=os.environ.get("CS_SIEM", ""),
                   help="udp://hote:514, tcp://hote:514 ou tls://hote:6514 (variable CS_SIEM)")
    p.add_argument("--ca", default=os.environ.get("CS_SIEM_CA") or None,
                   help="certificat de l'autorité du SIEM, pour tls:// (variable CS_SIEM_CA)")
    p.add_argument("--position", default=None,
                   help="fichier de position (défaut : à côté de la base)")
    p.add_argument("--intervalle", type=float, default=5.0)
    p.add_argument("--depuis-debut", action="store_true",
                   help="au premier lancement, envoyer aussi tout l'historique")
    p.add_argument("--une-fois", action="store_true")
    p.add_argument("--test", action="store_true", help="envoyer un message de test et s'arrêter")
    args = p.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    if not args.destination:
        sys.exit("Aucune destination : renseigner CS_SIEM dans /etc/cabinetshield/environnement "
                 "(ex. CS_SIEM=tcp://192.168.1.50:514).")
    try:
        destination = Destination(args.destination, ca=args.ca)
    except ValueError as e:
        sys.exit(str(e))
    position = args.position or str(Path(args.db).with_name("siem-position.json"))
    export = Export(args.db, destination, position, depuis_debut=args.depuis_debut)

    if args.test:
        try:
            export.message_de_test()
        except OSError as e:
            sys.exit(f"Échec de l'envoi vers {destination} : {e}")
        print(f"Message de test envoyé à {destination}.")
        return
    if args.une_fois:
        print(f"{export.cycle()} message(s) envoyé(s)")
        return
    arret = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: arret.set())
    signal.signal(signal.SIGINT, lambda *_: arret.set())
    export.boucle(args.intervalle, arret)


if __name__ == "__main__":
    main()
