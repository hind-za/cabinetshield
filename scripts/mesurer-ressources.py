#!/usr/bin/env python3
"""Mesure la mémoire (RSS) et le processeur de processus en cours, par lecture de /proc.

    python3 scripts/mesurer-ressources.py --duree 60 --motif "python3 -m collector" \
        --motif "python3 -m api" --motif "python3 -m endpoint" --motif suricata
    sudo python3 scripts/mesurer-ressources.py --services --duree 300   # services installés

CPU : pourcentage d'UN cœur (100 % = un cœur occupé en permanence), moyenne sur la durée.
RSS : mémoire physique réellement occupée ; on donne la moyenne et le maximum échantillonnés,
et VmHWM (le pic vu par le noyau depuis le démarrage du processus).
"""
import argparse
import json
import os
import subprocess
import time

TIC = os.sysconf("SC_CLK_TCK")
SERVICES = ["suricata", "cabinetshield-collecteur", "cabinetshield-api",
            "cabinetshield-endpoint"]


def pids_par_motif(motif):
    r = subprocess.run(["pgrep", "-f", motif], capture_output=True, text=True)
    return [int(p) for p in r.stdout.split() if int(p) != os.getpid()]


def pid_service(nom):
    r = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", nom],
                       capture_output=True, text=True)
    pid = int(r.stdout.strip() or 0)
    return [pid] if pid else []


def lire(pid):
    with open(f"/proc/{pid}/stat") as f:
        champs = f.read().rsplit(")", 1)[1].split()
    cpu = int(champs[11]) + int(champs[12])           # utime + stime, en tics
    rss = hwm = 0
    with open(f"/proc/{pid}/status") as f:
        for ligne in f:
            if ligne.startswith("VmRSS:"):
                rss = int(ligne.split()[1])
            elif ligne.startswith("VmHWM:"):
                hwm = int(ligne.split()[1])
    return cpu, rss, hwm


def mesurer(cibles, duree, pas=1.0):
    """cibles : {nom: [pid, ...]} (un processus et ses éventuels fils listés)."""
    debut = {n: sum(lire(p)[0] for p in pids) for n, pids in cibles.items()}
    rss = {n: [] for n in cibles}
    t0 = time.monotonic()
    while time.monotonic() - t0 < duree:
        for n, pids in cibles.items():
            try:
                rss[n].append(sum(lire(p)[1] for p in pids))
            except FileNotFoundError:
                pass
        time.sleep(pas)
    ecoule = time.monotonic() - t0
    resultat = {}
    for n, pids in cibles.items():
        try:
            fin = sum(lire(p)[0] for p in pids)
            hwm = sum(lire(p)[2] for p in pids)
        except FileNotFoundError:
            continue
        r = rss[n] or [0]
        resultat[n] = {"cpu_pourcent": round(100 * (fin - debut[n]) / TIC / ecoule, 2),
                       "rss_moyen_mo": round(sum(r) / len(r) / 1024, 1),
                       "rss_max_mo": round(max(r) / 1024, 1),
                       "pic_noyau_mo": round(hwm / 1024, 1)}
    return resultat


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--duree", type=float, default=60)
    p.add_argument("--motif", action="append", default=[], help="motif pgrep -f")
    p.add_argument("--services", action="store_true", help="services systemd installés")
    p.add_argument("--etiquette", default="mesure")
    args = p.parse_args()
    cibles = {}
    for m in args.motif:
        pids = pids_par_motif(m)
        if pids:
            cibles[m] = pids
    if args.services:
        for s in SERVICES:
            pids = pid_service(s)
            if pids:
                cibles[s] = pids
    if not cibles:
        raise SystemExit("aucun processus trouvé")
    resultat = mesurer(cibles, args.duree)
    total = {"rss_moyen_mo": round(sum(r["rss_moyen_mo"] for r in resultat.values()), 1),
             "cpu_pourcent": round(sum(r["cpu_pourcent"] for r in resultat.values()), 2)}
    with open("/proc/meminfo") as f:
        info = dict(l.split(":", 1) for l in f)
    print(json.dumps({"etiquette": args.etiquette, "duree_s": args.duree,
                      "processus": resultat, "total": total,
                      "memoire_disponible_vm_mo": int(info["MemAvailable"].split()[0]) // 1024},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
