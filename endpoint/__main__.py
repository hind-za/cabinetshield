"""Lancement : python3 -m endpoint [--config config/endpoint.toml] [--db ...] [--une-fois]

Droits : l'agent n'a pas besoin d'être root. En service (deploy/systemd), il tourne sous le
compte du service avec la seule capacité CAP_DAC_READ_SEARCH (lire tous les fichiers sans
pouvoir les modifier), nécessaire pour /etc/shadow, /root/.ssh, audit.log et journald.
"""
import argparse
import logging
import os
import sys
from pathlib import Path

from .agent import Agent
from .config import ErreurConfig, charger

RACINE = Path(__file__).resolve().parent.parent


def main():
    p = argparse.ArgumentParser(description="CabinetShield : agent endpoint")
    p.add_argument("--config", default=os.environ.get("CS_ENDPOINT_CONFIG",
                                                      str(RACINE / "config" / "endpoint.toml")))
    p.add_argument("--db", default=os.environ.get("CS_DB",
                                                  str(RACINE / "data" / "cabinetshield.db")))
    p.add_argument("--une-fois", action="store_true",
                   help="démarrage (référence, contrôle complet) puis un seul passage")
    args = p.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        config = charger(args.config if Path(args.config).exists() else None)
    except ErreurConfig as e:
        sys.exit(f"Configuration invalide : {e}")
    agent = Agent(config, args.db)
    if args.une_fois:
        agent.demarrer()
        print(agent.cycle())
        print(agent.fichiers.etat())
        agent.fermer()
    else:
        agent.boucle()


if __name__ == "__main__":
    main()
