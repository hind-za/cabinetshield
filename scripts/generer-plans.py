#!/usr/bin/env python3
"""Écrit web/plans-reponse.json à partir de docs/plans-reponse.md (source unique des plans) :

    python3 scripts/generer-plans.py            # écrit le fichier
    python3 scripts/generer-plans.py --verifier # code 1 si le fichier n'est plus à jour

L'interface affiche ce fichier dans l'incident ouvert (tâche B8). tests/test_web.py vérifie
qu'il correspond au document : corriger un plan se fait dans docs/plans-reponse.md seulement.
Auteur : Hind Zabrati (étudiante B).
"""
import json
import re
import sys
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
SOURCE = RACINE / "docs" / "plans-reponse.md"
SORTIE = RACINE / "web" / "plans-reponse.json"


def brut(texte):
    """Texte simple : sans gras ni code Markdown, sur une ligne, sans renvoi vers docs/."""
    texte = " ".join(texte.split())
    texte = re.sub(r"\s*\(voir `docs/[^)]*\)", "", texte)
    return texte.replace("**", "").replace("`", "")


def lignes_tableau(section):
    """Cellules des lignes d'un tableau Markdown, sans l'en-tête ni le trait."""
    lignes = [l for l in section.splitlines() if l.startswith("|")]
    return [[brut(c) for c in l.strip().strip("|").split("|")] for l in lignes[2:]]


def paragraphe(section, debut):
    """(libellé, contenu) du paragraphe « **debut…** : contenu », jusqu'à la ligne vide."""
    m = re.search(rf"^\*\*({debut}[^*]*)\*\*(?: :)?(.*?)(?=\n\n|\Z)", section, re.S | re.M)
    if not m:
        raise ValueError(f"paragraphe « {debut} » introuvable")
    return m.group(1), m.group(2)


def plan(titre, section):
    actions, precedent = [], None
    for minute, action, qui in lignes_tableau(section):
        precedent = precedent if qui == "Idem" else qui
        actions.append({"minute": int(minute), "action": action, "qui": precedent})
    a_eviter = paragraphe(section, "À ne pas faire")[1]
    puces = re.split(r"\n- ", a_eviter)[1:] or [a_eviter]
    # Une consigne écrite sur une seule ligne commence en minuscule après « : »
    puces = [p[0].upper() + p[1:] for p in map(brut, puces)]
    ensuite = brut(paragraphe(section, "Ensuite")[1])
    return {"titre": titre, "quand": brut(paragraphe(section, "Quand")[1]).split(". C'est")[0].rstrip("."),
            "actions": actions, "a_ne_pas_faire": puces,
            "ensuite": ensuite[0].upper() + ensuite[1:]}


def generer():
    texte = SOURCE.read_text(encoding="utf-8")
    contacts = texte.split("### À remplir par le cabinet")[1].split("\n---")[0]
    plans = {}
    for cle, titre, section in re.findall(r"^## `(\w+)` : ([^\n]+)\n(.*?)(?=^---)", texte,
                                          re.S | re.M):
        plans[cle] = plan(titre, section)
    return json.dumps({"contacts": [c[0] for c in lignes_tableau(contacts)], "plans": plans},
                      ensure_ascii=False, indent=2) + "\n"


if __name__ == "__main__":
    contenu = generer()
    if "--verifier" in sys.argv:
        a_jour = SORTIE.exists() and SORTIE.read_text(encoding="utf-8") == contenu
        print("à jour" if a_jour else "à régénérer : python3 scripts/generer-plans.py")
        sys.exit(0 if a_jour else 1)
    SORTIE.write_text(contenu, encoding="utf-8", newline="\n")
    print(f"{SORTIE.relative_to(RACINE).as_posix()} écrit")
