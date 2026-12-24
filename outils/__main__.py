"""Outils CabinetShield.

    python3 -m outils verifier-journal [--db ...] [--ancres ...]   # code 0 si intègre, 2 sinon
    python3 -m outils ancrer [--db ...] [--ancres ...]             # (minuteur systemd horaire)
    python3 -m outils purger [--jours 180] [--journal-jours 1095] [--simulation]   # (quotidien)
    python3 -m outils retrouver CODE [--config ...]                # fichier patient masqué
"""
import argparse
import json
import os
import sys
from pathlib import Path

from commun import base as cbase
from commun import journal

from .retention import DUREE_JOURNAL, DUREE_PAR_DEFAUT, purger, purger_journal

RACINE = Path(__file__).resolve().parent.parent
ANCRES = os.environ.get("CS_ANCRES", "/var/lib/cabinetshield/ancres-journal.log")


def main():
    p = argparse.ArgumentParser(prog="python3 -m outils", description="Outils CabinetShield")
    p.add_argument("--db", default=os.environ.get("CS_DB",
                                                  str(RACINE / "data" / "cabinetshield.db")))
    sous = p.add_subparsers(dest="commande", required=True)
    v = sous.add_parser("verifier-journal", help="vérifie le chaînage et les ancres")
    v.add_argument("--ancres", default=ANCRES)
    a = sous.add_parser("ancrer", help="recopie la dernière empreinte hors de la base")
    a.add_argument("--ancres", default=ANCRES)
    pu = sous.add_parser("purger", help="applique la durée de conservation")
    pu.add_argument("--jours", type=int, default=DUREE_PAR_DEFAUT)
    pu.add_argument("--journal-jours", type=int, default=DUREE_JOURNAL,
                    help="conservation du journal d'audit (CS_JOURNAL_JOURS, 3 ans par défaut)")
    pu.add_argument("--ancres", default=ANCRES)
    pu.add_argument("--simulation", action="store_true", help="compte sans supprimer")
    r = sous.add_parser("retrouver", help="retrouve le fichier patient d'un code [f-xxxxxxxx]")
    r.add_argument("code")
    r.add_argument("--config", default=os.environ.get(
        "CS_ENDPOINT_CONFIG", str(RACINE / "config" / "endpoint.toml")))
    args = p.parse_args()

    if args.commande == "retrouver":
        return retrouver(args.code, args.config)

    cle = journal.charger_cle()
    conn = cbase.ouvrir(args.db, "outils", cle=cle, creer=False)
    if args.commande == "verifier-journal":
        r = journal.verifier(conn, cle[0], cle[1], args.ancres)
        print(json.dumps(r, ensure_ascii=False, indent=2))
        if r["mode"] == "sans_cle":
            print("Attention : aucune clé de journal (mode sans_cle) ; seules les modifications "
                  "naïves sont détectables.", file=sys.stderr)
        return 0 if r["integre"] else 2
    if args.commande == "ancrer":
        ligne = journal.ancrer(conn, args.ancres)
        print(ligne or "rien de nouveau à ancrer")
        return 0
    if args.commande == "purger":
        bilan = purger(conn, args.jours, args.simulation)
        try:
            bilan["journal"] = purger_journal(conn, args.journal_jours, args.simulation,
                                              args.ancres)
        except ValueError as e:
            bilan["journal"] = {"erreur": str(e)}
        print(json.dumps(bilan, ensure_ascii=False, indent=2))
        return 0 if "erreur" not in bilan["journal"] else 2


def retrouver(code, chemin_config):
    """Le prestataire, sur l'appareil, retrouve le vrai fichier derrière un code masqué."""
    from endpoint.config import charger
    from endpoint.integrite import code_nom
    code = code.strip("[]").split("-")[-1].split(".")[0].lower()
    cle, _ = journal.charger_cle()
    config = charger(chemin_config if Path(chemin_config).exists() else None)
    trouves = 0
    for racine in config["patients"]["dossiers"]:
        for dossier, sous, fichiers in os.walk(racine):
            for nom in sous + fichiers:
                if code_nom(nom, cle) == code:
                    print(os.path.join(dossier, nom))
                    trouves += 1
    if not trouves:
        print("Aucun fichier ne correspond (supprimé, renommé, ou autre clé de journal).",
              file=sys.stderr)
    return 0 if trouves else 1


if __name__ == "__main__":
    sys.exit(main())
