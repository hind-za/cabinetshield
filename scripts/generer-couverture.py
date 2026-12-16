#!/usr/bin/env python3
"""Écrit docs/couverture.md à partir du catalogue (source unique) :
    python3 scripts/generer-couverture.py > docs/couverture.md"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from commun import catalogue as c  # noqa: E402

S = c.SIGNATURES
L = ["# Couverture ATT&CK de CabinetShield", "",
     "*Généré depuis `commun/catalogue.py` par `scripts/generer-couverture.py` : ne pas modifier "
     "à la main.*", "",
     "Identifiants de la matrice ATT&CK Enterprise, **vérifiés un par un sur attack.mitre.org le "
     "16/12/2026 (ATT&CK v20.1)**. La v20 a réorganisé la défense : « Désactivation d'outils de "
     "sécurité » est passée de T1562.001 à **T1685**, sous la nouvelle tactique **TA0112** "
     "(Defense Impairment) ; TA0005 s'appelle désormais « Stealth ».",
     "",
     f"**{len(S)} détections** ({sum(r.source == 'reseau' for r in S.values())} réseau, "
     f"{sum(r.source == 'endpoint' for r in S.values())} endpoint), "
     f"**{len({r.mitre for r in S.values()})} techniques**, {len(c.SCENARIOS)} scénarios.", ""]
for cle, sc in c.SCENARIOS.items():
    L += [f"## {sc['libelle']} (`{cle}`)", "", sc["description"], "",
          "| Étape | Technique | Détection | Source | Gravité |", "|---|---|---|---|---|"]
    for t in sc["etapes"]:
        tid, tlib = c.TACTIQUES[t]
        dets = [(sid, r) for sid, r in sorted(S.items()) if r.scenario == cle and r.tactique == t]
        if not dets:
            L.append(f"| {tlib} ({tid}) | — | **non couverte** | | |")
        for sid, r in dets:
            L.append(f"| {tlib} ({tid}) | {r.mitre} {c.TECHNIQUES[r.mitre]} | {sid} {r.titre} "
                     f"| {r.source} | {r.gravite} |")
    L.append("")
L += ["## Ce que CabinetShield ne détecte pas", "", "| Sujet | Pourquoi |", "|---|---|"]
L += [f"| {x['sujet']} | {x['explication']} |" for x in c.LIMITES]
print("\n".join(L))
