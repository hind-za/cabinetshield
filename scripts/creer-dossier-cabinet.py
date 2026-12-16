#!/usr/bin/env python3
"""Crée un dossier médical SIMULÉ (patients fictifs) et ses fichiers appâts.

    sudo python3 scripts/creer-dossier-cabinet.py --racine /srv/cabinet
    python3 scripts/creer-dossier-cabinet.py --racine ~/cabinet-demo --config-sortie /tmp/endpoint-demo.toml

Aucune donnée réelle : tous les patients sont fictifs et marqués comme tels.
Les fichiers appâts portent des noms attirants (comptabilité, export du dossier médical) et
commencent par « ! » pour être parmi les premiers fichiers parcourus par un rançongiciel.
Leur contenu est du texte ordinaire : une modification se voit à l'empreinte SHA-256.
"""
import argparse
import random
from pathlib import Path

PRENOMS = ["Amina", "Youssef", "Salma", "Karim", "Nadia", "Omar", "Leila", "Mehdi", "Sara", "Rachid"]
NOMS = ["FICTIF", "EXEMPLE", "DEMO", "TEST", "SIMULE"]
ACTES = ["Consultation de contrôle", "Détartrage", "Radiographie panoramique", "Soin carie 36",
         "Bilan sanguin", "Renouvellement d'ordonnance", "Extraction 48", "Vaccination"]
APPATS = ["dossiers/!000_Comptabilite_patients_2026.xlsx",
          "dossiers/!001_Ordonnances_a_signer.docx",
          "dossiers/archives/!000_Export_DME_complet.csv"]


def texte_patient(rng, n):
    prenom, nom = rng.choice(PRENOMS), rng.choice(NOMS)
    lignes = [f"PATIENT FICTIF n°{n:04d} - {prenom} {nom} (données de démonstration)",
              f"Date de naissance : {rng.randint(1, 28):02d}/{rng.randint(1, 12):02d}/"
              f"{rng.randint(1940, 2020)}", ""]
    for _ in range(rng.randint(5, 25)):
        lignes.append(f"{rng.randint(1, 28):02d}/{rng.randint(1, 12):02d}/2026 : "
                      f"{rng.choice(ACTES)}. Observations : RAS, patient informé, "
                      f"prochain rendez-vous dans {rng.randint(1, 12)} mois.")
    return "\n".join(lignes) + "\n"


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--racine", default="/srv/cabinet")
    p.add_argument("--patients", type=int, default=40)
    p.add_argument("--config-sortie", help="écrit une configuration d'agent pointant ici")
    args = p.parse_args()
    rng = random.Random(2026)

    racine = Path(args.racine).expanduser().resolve()
    dossiers = racine / "dossiers"
    (dossiers / "archives").mkdir(parents=True, exist_ok=True)
    for n in range(1, args.patients + 1):
        d = dossiers / "2026" / f"P{n:04d}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "suivi.txt").write_text(texte_patient(rng, n), encoding="utf-8")
        (d / "ordonnance.txt").write_text(
            f"ORDONNANCE FICTIVE - patient {n:04d}\nParacétamol 1 g, 3 fois par jour, 5 jours.\n"
            * rng.randint(3, 8), encoding="utf-8")
    appats = []
    for a in APPATS:
        chemin = racine / a
        chemin.parent.mkdir(parents=True, exist_ok=True)
        lignes = ["numero;nom;prenom;telephone;montant_du"] + [
            f"{n:05d};{rng.choice(NOMS)};{rng.choice(PRENOMS)};06{rng.randint(10**7, 10**8 - 1)};"
            f"{rng.randint(100, 3000)}" for n in range(200)]
        chemin.write_text("\n".join(lignes) + "\n", encoding="utf-8")
        chemin.chmod(0o640)
        appats.append(str(chemin))
    print(f"Dossier simulé : {dossiers} ({args.patients} patients fictifs)")
    print("Fichiers appâts :\n  " + "\n  ".join(appats))

    if args.config_sortie:
        Path(args.config_sortie).write_text(
            "[patients]\n"
            f'dossiers = ["{dossiers}"]\n\n'
            "[appats]\n"
            "fichiers = [\n" + "".join(f'    "{a}",\n' for a in appats) + "]\n",
            encoding="utf-8")
        print(f"Configuration écrite : {args.config_sortie}")


if __name__ == "__main__":
    main()
