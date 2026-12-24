#!/usr/bin/env python3
"""Test de bout en bout d'une installation réelle (services systemd en marche).

    sudo python3 scripts/tester-installation.py

Sans danger : les attaques sont des paquets fabriqués, rejoués sur l'interface de capture
(dummy0), et l'agent est testé en ajoutant une ligne à un fichier appât fictif.
Mesure pour chaque cas : détecté ou non, et en combien de secondes. Sert aussi de base au
banc d'essai (docs/banc-essai.md).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE / "tests"))

API = "http://127.0.0.1:5000"
INTERFACE = "dummy0"
APPAT = "/srv/cabinet/dossiers/!000_Comptabilite_patients_2026.xlsx"
DELAI_MAX = 20          # secondes d'attente par cas


def api(chemin, jeton):
    req = urllib.request.Request(API + chemin, headers={"Authorization": f"Bearer {jeton}"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def sids_vus(jeton, depuis):
    """{sid: première date} des alertes vues depuis « depuis » (date UTC ISO)."""
    vus, page = {}, 1
    while True:
        j = api(f"/api/alerts?page_size=100&page={page}&depuis={depuis}", jeton)
        for a in j["alertes"]:
            sid = a.get("signature_id")
            if sid is None:                # API antérieure : le numéro n'est que dans le détail
                sid = api(f"/api/alerts/{a['id']}", jeton).get("signature_id")
            vus.setdefault(sid, a["derniere_vue"])
        if page * 100 >= j["total"]:
            return vus
        page += 1


def attendre(jeton, depuis, attendus, t0):
    """Secondes jusqu'à ce que tous les sid attendus soient vus (None si délai dépassé)."""
    while time.monotonic() - t0 < DELAI_MAX:
        if attendus <= set(sids_vus(jeton, depuis)):
            return time.monotonic() - t0
        time.sleep(0.5)
    return None


def maintenant():
    """Début de la fenêtre d'un cas, à la seconde (comme les dates stockées). Pas de marge
    en arrière : elle ferait compter la fin du cas précédent."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def regles_limitees():
    """Règles avec « threshold: type limit » : une seule alerte par source et par période,
    pour ne pas inonder l'interface pendant une attaque qui dure."""
    regles = Path("/etc/suricata/rules/local.rules")
    if not regles.exists():
        regles = RACINE / "config" / "suricata" / "local.rules"
    sids = set()
    for ligne in regles.read_text().splitlines():
        if "type limit" in ligne and "sid:" in ligne:
            sids.add(int(ligne.split("sid:")[1].split(";")[0]))
    return sids


def main():
    if os.geteuid() != 0:
        sys.exit("À lancer avec sudo (lecture du jeton, rejeu sur dummy0, fichier appât).")
    for outil in ("tcpreplay", "cabinetshield-outils"):
        if not shutil.which(outil):
            sys.exit(f"{outil} introuvable : installation incomplète ?")
    # Deux tests en même temps verraient chacun les alertes de l'autre : on l'interdit.
    import fcntl
    verrou = open("/run/cabinetshield-test.lock", "w")
    try:
        fcntl.flock(verrou, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("Un autre test est déjà en cours (autre terminal ?) : attendre qu'il finisse.")
    jeton = Path("/etc/cabinetshield/jeton").read_text().strip()
    # Juste après une installation, les services redémarrent : attendre que l'API réponde.
    for _ in range(60):
        try:
            urllib.request.urlopen(API + "/api/health", timeout=2).close()
            break
        except OSError:
            time.sleep(0.5)
    else:
        sys.exit("L'API ne répond pas sur 127.0.0.1:5000 : systemctl status cabinetshield-api")
    time.sleep(3)          # l'agent finit son contrôle initial des fichiers
    resultats = []

    # 1. Agent endpoint : un fichier appât est modifié
    depuis, t0 = maintenant(), time.monotonic()
    with open(APPAT, "a") as f:
        f.write("ligne ajoutée par tester-installation.py\n")
    d = attendre(jeton, depuis, {9000001}, t0)
    resultats.append(("Agent : fichier appât modifié", {9000001}, d, set(), ""))

    # 2. Réseau : chaque scénario rejoué sur dummy0, l'un après l'autre
    import pcaps                                   # noqa: E402 (scapy, chargé seulement ici)
    dossier = Path(tempfile.mkdtemp(prefix="cs-test-"))
    attendus_par_cas = pcaps.ecrire(dossier)
    limitees = regles_limitees()
    # Les limites durent une heure : un test relancé dans l'heure retrouve ces règles muettes.
    il_y_a_1h = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
    deja_signalees = set(sids_vus(jeton, il_y_a_1h)) & limitees
    for nom, attendus_bruts in attendus_par_cas.items():
        # Une règle limitée déjà déclenchée plus tôt dans ce test par la même source reste
        # silencieuse : c'est le comportement voulu, pas un oubli de détection.
        retenues = attendus_bruts & limitees & deja_signalees
        attendus = attendus_bruts - retenues
        depuis, t0 = maintenant(), time.monotonic()
        subprocess.run(["tcpreplay", "-q", "-i", INTERFACE, "--topspeed", str(dossier / f"{nom}.pcap")],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if attendus:
            d = attendre(jeton, depuis, attendus, t0)
        else:
            time.sleep(5)                          # trafic normal : rien ne doit apparaître
            d = 0.0
        vus = set(sids_vus(jeton, depuis))
        deja_signalees |= vus
        note = (f"{sorted(retenues)} déjà signalée(s) dans l'heure (limite anti-répétition)"
                if retenues else "")
        resultats.append((f"Réseau : {nom}", attendus_bruts, d, vus - attendus_bruts, note))
        time.sleep(2)                              # un cas ne pollue pas le suivant
    shutil.rmtree(dossier, ignore_errors=True)

    # 3. Bilan
    print(f"\n{'Cas':42s} {'Détecté':9s} {'Délai':>7s}  Remarque")
    ok = 0
    for nom, attendus, d, autres, note in resultats:
        detecte = d is not None
        ok += detecte and not (not attendus and autres)
        etat = ("oui" if detecte else "NON") if attendus else ("rien" if not autres else "FAUX +")
        delai = f"{d:5.1f} s" if (d is not None and attendus and d > 0) else "    -  "
        remarque = "; ".join(x for x in (note, f"autres alertes : {sorted(autres)}" if autres else "") if x)
        print(f"{nom:42s} {etat:9s} {delai:>7s}  {remarque}")
    print(f"\n{ok}/{len(resultats)} cas conformes.")

    print("\nIncidents ouverts les plus graves :")
    for i in api("/api/incidents?ouverts=1&tri=score&page_size=5", jeton)["incidents"]:
        print(f"  score {i['score']:3d} ({i['gravite']:10s}) {i['titre']}  [{i['nb_alertes']} alerte(s)]")
    v = api("/api/journal/verification", jeton)
    print(f"\nJournal d'audit : {'INTÈGRE' if v['integre'] else 'ALTÉRÉ : ' + str(v['raison'])}"
          f" ({v['lignes']} lignes, mode {v['mode']}, {v['ancres_verifiees']} ancre(s) vérifiée(s))")
    capteurs = api("/api/sensors/status", jeton)["capteurs"]
    print("Capteurs : " + ", ".join(f"{c['nom']} = {c['etat']}" for c in capteurs))
    sys.exit(0 if ok == len(resultats) and v["integre"] else 1)


if __name__ == "__main__":
    main()
