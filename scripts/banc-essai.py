#!/usr/bin/env python3
"""Banc d'essai (tâche B12) : lance la simulation et mesure ce que CabinetShield en a vu.

    sudo python3 scripts/banc-essai.py                       # affiche le tableau (≈ 2 min)
    sudo python3 scripts/banc-essai.py --observation 60 --sortie docs/banc-essai.md

1. scripts/simuler-attaques.sh joue les 4 scénarios ; pour chaque étape on note si les
   détections attendues apparaissent dans l'API, et après combien de secondes.
2. Faux positifs : trafic normal rejoué, puis --observation minutes sans aucune attaque.

Le délai est celui que verrait l'utilisateur : de l'action jusqu'à l'API, à 0,5 s près.
Auteur : Hind Zabrati (étudiante B).
"""
import argparse
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))
sys.path.insert(0, str(RACINE / "tests"))
from commun.catalogue import SCENARIOS, SIGNATURES  # noqa: E402

# étape (repère écrit par simuler-attaques.sh) : (scénario, description, détections attendues)
ETAPES = {
    "balayage_ports": ("reconnaissance", "Balayage de ports", {1000022}),
    "ssh_internet": ("acces_distant", "SSH depuis Internet", {1000016}),
    "rdp_internet": ("acces_distant", "Bureau à distance depuis Internet", {1000013}),
    "rdp_force_brute": ("acces_distant", "Mots de passe essayés en rafale (RDP)", {1000014}),
    "smb_internet": ("ransomware", "Partage Windows contacté depuis Internet", {1000010}),
    "smbv1_actif": ("ransomware", "Ancien protocole SMBv1", {1000012}),
    "smb_balayage": ("ransomware", "Recherche de partages sur le réseau", {1000011}),
    "rdp_interne": ("ransomware", "Bureau à distance entre deux postes", {1000015}),
    "rancongiciel_poste": ("ransomware", "25 fichiers fictifs chiffrés et renommés",
                           {9000004, 9000005, 9000006}),
    "fichier_appat": ("ransomware", "Fichier appât modifié", {9000001}),
    "suppression": ("ransomware", "Suppression massive de fichiers", {9000009}),
    "pacs_expose": ("exfiltration", "Serveur d'images contacté depuis Internet", {1000019}),
    "dicom_sortant": ("exfiltration", "Images DICOM envoyées dehors", {1000017}),
    "dicom_port_inhabituel": ("exfiltration", "DICOM caché sur un autre port", {1000018}),
    "hl7_sortant": ("exfiltration", "Messages HL7 envoyés dehors", {1000020}),
}
ATTENDUES = set().union(*(sids for _, _, sids in ETAPES.values()))
ATTENTE_FINALE = 20        # secondes laissées aux dernières détections
DEBUT, FIN = "<!-- resultats:debut -->", "<!-- resultats:fin -->"


def durees_limites(regles):
    """{sid: secondes} des règles qui n'alertent qu'une fois par période (limit, both)."""
    motif = re.compile(r"threshold:\s*type (?:limit|both),[^;]*seconds (\d+);.*?sid:(\d+);")
    return {int(m[2]): int(m[1]) for m in map(motif.search, regles.splitlines()) if m}


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def evaluer(reperes, observations, muettes):
    """Une ligne par étape jouée.

    reperes : [(étape, instant)] ; observations : [(instant de lecture, {sid: derniere_vue})],
    dans l'ordre ; muettes : sid déjà signalés avant l'essai et encore sous leur limite.
    """
    lignes = []
    for etape, t0 in reperes:
        scenario, description, attendues = ETAPES[etape]
        delais = {}
        for sid in attendues:
            for t, vues in observations:
                if t >= t0 and vues.get(sid, "") >= iso(t0):
                    delais[sid] = t - t0
                    break
        manquantes = attendues - set(delais)
        # Une règle limitée et déjà déclenchée se tait volontairement : ni succès, ni échec.
        etat = ("oui" if not manquantes else "non mesurable" if manquantes <= muettes else "NON")
        lignes.append({"scenario": scenario, "description": description, "attendues": attendues,
                       "etat": etat, "manquantes": manquantes,
                       "delai": max(delais.values()) if delais and not manquantes else None})
    return lignes


def nom_regle(sid):
    return f"{sid} {SIGNATURES[sid].titre}" if sid in SIGNATURES else f"{sid} (règle externe)"


def secondes(d):
    return "" if d is None else f"{d:.1f} s".replace(".", ",")


def rapport(lignes, autres, faux, observation, conditions):
    """Résultats en Markdown."""
    mesurables = [l for l in lignes if l["etat"] != "non mesurable"]
    detectees = [l for l in mesurables if l["etat"] == "oui"]
    delais = sorted(l["delai"] for l in detectees)
    r = [f"*Mesuré le {conditions}.*", "",
         "| Scénario | Étape simulée | Détections attendues | Détecté | Délai |",
         "|---|---|---|---|---|"]
    for l in lignes:
        etat = l["etat"]
        if l["manquantes"]:
            etat += f" (manque {', '.join(map(str, sorted(l['manquantes'])))})"
        r.append(f"| {SCENARIOS[l['scenario']]['libelle']} | {l['description']} | "
                 f"{', '.join(map(str, sorted(l['attendues'])))} | {etat} | {secondes(l['delai'])} |")
    r += ["", f"**Étapes détectées : {len(detectees)} sur {len(mesurables)} mesurables**"
          + (f", délai médian {secondes(delais[len(delais) // 2])}, maximum {secondes(delais[-1])}."
             if delais else ".")]
    if len(mesurables) < len(lignes):
        r.append(f"{len(lignes) - len(mesurables)} étape(s) non mesurable(s) : règle limitée à une "
                 "alerte par période et déjà déclenchée avant l'essai.")
    r += ["", "**Autres alertes pendant la simulation :** "
          + (" ; ".join(nom_regle(s) for s in sorted(autres)) if autres else "aucune") + ".",
          "", f"**Faux positifs** (trafic normal rejoué, puis {observation:g} min sans attaque) : "
          + (" ; ".join(nom_regle(s) for s in sorted(faux)) if faux else "aucun") + "."]
    return "\n".join(r)


def inserer(document, resultats):
    """Remplace la partie entre les deux repères du document."""
    if document.count(DEBUT) != 1 or document.count(FIN) != 1:
        raise ValueError(f"repères {DEBUT} et {FIN} introuvables")
    avant, reste = document.split(DEBUT)
    return f"{avant}{DEBUT}\n{resultats}\n{FIN}{reste.split(FIN)[1]}"


def charger_testeur():
    """Fonctions communes de tester-installation.py (nom avec tiret : import par chemin)."""
    spec = importlib.util.spec_from_file_location("testeur", RACINE / "scripts" / "tester-installation.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def demarrage_suricata():
    """Heure du dernier démarrage de Suricata (0 si inconnue) : il oublie alors ses limites."""
    r = subprocess.run(["systemctl", "show", "suricata", "-p", "ActiveEnterTimestamp", "--value",
                        "--timestamp=unix"], capture_output=True, text=True)
    m = re.fullmatch(r"@(\d+)", r.stdout.strip())
    return int(m[1]) if m else 0


def informatives(sids):
    """Sans les alertes de simple traçabilité (ex. 9000014 : ce script est lancé avec sudo)."""
    return {s for s in sids if s not in SIGNATURES or SIGNATURES[s].gravite != "informatif"}


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--pause", type=int, default=3, help="secondes entre deux étapes (3)")
    p.add_argument("--observation", type=float, default=1, help="minutes sans attaque (1)")
    p.add_argument("--reseau-seul", action="store_true", help="sans le faux rançongiciel")
    p.add_argument("--sortie", type=Path, help="document où écrire les résultats")
    args = p.parse_args()
    if os.geteuid() != 0:
        sys.exit("À lancer avec sudo (lecture du jeton, rejeu sur dummy0).")
    if args.sortie:
        inserer(args.sortie.read_text(encoding="utf-8"), "")     # échouer avant, pas après l'essai
    import fcntl
    verrou = open("/run/cabinetshield-test.lock", "w")
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Un autre test est déjà en cours : attendre qu'il finisse.")
    testeur = charger_testeur()
    jeton = Path("/etc/cabinetshield/jeton").read_text().strip()
    regles = Path("/etc/suricata/rules/local.rules")
    limites = durees_limites(regles.read_text(encoding="utf-8"))
    maintenant, demarrage = time.time(), demarrage_suricata()
    muettes = {s for s, duree in limites.items()
               if s in testeur.sids_vus(jeton, iso(max(maintenant - duree, demarrage)))}

    # 1. Simulation, pendant qu'un second fil interroge l'API
    depart, observations, arret = time.time(), [], threading.Event()

    def surveiller():
        while not arret.is_set():
            try:
                vues = testeur.sids_vus(jeton, iso(depart))
                observations.append((time.time(), vues))
            except OSError as e:
                print(f"  API injoignable : {e}", file=sys.stderr)
            arret.wait(0.5)

    fil = threading.Thread(target=surveiller, daemon=True)
    fil.start()
    commande = [str(RACINE / "scripts" / "simuler-attaques.sh"), "--pause", str(args.pause)]
    if args.reseau_seul:
        commande.append("--reseau-seul")
    reperes = []
    with subprocess.Popen(commande, stdout=subprocess.PIPE, text=True, encoding="utf-8",
                          env={**os.environ, "CS_BANC": "1"}) as simulation:
        for ligne in simulation.stdout:
            if ligne.startswith("@"):
                reperes.append((ligne[1:].strip(), time.time()))
            else:
                print(ligne, end="")
    if simulation.returncode:
        arret.set()
        sys.exit(f"La simulation a échoué (code {simulation.returncode}) : rien n'a été mesuré.")
    limite = time.time() + ATTENTE_FINALE
    while time.time() < limite and any(l["etat"] == "NON" for l in evaluer(reperes, list(observations), muettes)):
        time.sleep(0.5)
    arret.set()
    fil.join()
    lignes = evaluer(reperes, observations, muettes)
    autres = informatives(set().union(*(v for _, v in observations)) - ATTENDUES)

    # 2. Faux positifs : trafic normal, puis observation sans attaque
    time.sleep(3)                                  # la fin de la simulation ne compte pas ici
    calme = testeur.maintenant()
    print(f"\nTrafic normal, puis observation pendant {args.observation:g} min…")
    import pcaps
    with tempfile.TemporaryDirectory(prefix="cs-banc-") as dossier:
        pcaps.ecrire(dossier)
        subprocess.run(["tcpreplay", "-q", "-i", testeur.INTERFACE, "--topspeed",
                        f"{dossier}/trafic_normal.pcap"], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(max(5, args.observation * 60))
    faux = informatives(testeur.sids_vus(jeton, calme))

    systeme = os.uname()
    resultats = rapport(lignes, autres, faux, args.observation,
                        f"{time.strftime('%d/%m/%Y à %H:%M')} sur {systeme.nodename} ({systeme.release})")
    print("\n" + resultats)
    if args.sortie:
        args.sortie.write_text(inserer(args.sortie.read_text(encoding="utf-8"), resultats),
                               encoding="utf-8")
        print(f"\nRésultats écrits dans {args.sortie}")
    sys.exit(0 if all(l["etat"] != "NON" for l in lignes) and not faux else 1)


if __name__ == "__main__":
    main()
