#!/bin/bash
# Banc de mesure des ressources (RAM, CPU), reproductible et SANS droits root.
#
#   ./scripts/banc-ressources.sh [DUREE_SECONDES]      (60 par défaut ; résultats dans /tmp/banc)
#
# Phase « repos » : chaîne complète lancée, aucun événement.
# Phase « charge » : 100 alertes Suricata par seconde dans eve.json, l'interface qui interroge
# l'API chaque seconde (3 routes), et un rançongiciel simulé qui chiffre 300 fichiers patients.
# Suricata en direct demande root : on mesure son pic mémoire en lecture de pcap (-r), avec
# toutes les règles CabinetShield.
set -euo pipefail
DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
DUREE="${1:-60}"
B=/tmp/banc
cd "$DEPOT"
pkill -f "python3 -m (collector|api|endpoint) .*$B" 2>/dev/null || true
rm -rf "$B"; mkdir -p "$B"
python3 scripts/creer-dossier-cabinet.py --racine "$B/cabinet" --patients 500 \
        --config-sortie "$B/endpoint.toml" > /dev/null
: > "$B/eve.json"
JETON=$(python3 -c "import secrets; print(secrets.token_urlsafe(32))")

python3 -m collector --eve "$B/eve.json" --db "$B/cs.db" > "$B/collecteur.log" 2>&1 &
SERVICES_PIDS="$!"
sleep 2
CS_TOKEN="$JETON" python3 -m api --db "$B/cs.db" --port 5055 > "$B/api.log" 2>&1 &
SERVICES_PIDS="$SERVICES_PIDS $!"
python3 -m endpoint --config "$B/endpoint.toml" --db "$B/cs.db" > "$B/endpoint.log" 2>&1 &
SERVICES_PIDS="$SERVICES_PIDS $!"
trap 'kill $SERVICES_PIDS 2>/dev/null || true' EXIT
sleep 5
MOTIFS=(--motif "python3 -m collector --eve $B" --motif "python3 -m api --db $B"
        --motif "python3 -m endpoint --config $B" --motif "journalctl -f -o json")

echo "== Phase 1 : repos ($DUREE s)"
python3 scripts/mesurer-ressources.py --duree "$DUREE" --etiquette repos "${MOTIFS[@]}" \
        | tee "$B/repos.json"

echo "== Phase 2 : charge ($DUREE s)"
python3 - "$B/eve.json" "$DUREE" <<'PY' &
import json, random, sys, time
from datetime import datetime, timezone
chemin, duree = sys.argv[1], float(sys.argv[2])
sids = [1000002, 1000003, 1000011, 1000013, 1000016, 1000017, 1000020, 2100001]
fin = time.time() + duree
with open(chemin, "a") as f:
    while time.time() < fin:
        for _ in range(100):
            t = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
            f.write(json.dumps({"timestamp": t, "event_type": "alert",
                "src_ip": f"192.168.1.{random.randint(2, 60)}", "src_port": random.randint(1024, 65535),
                "dest_ip": random.choice(["198.51.100.7", "192.168.1.10", "203.0.113.80"]),
                "dest_port": random.choice([22, 445, 3389, 104, 4444]), "proto": "TCP",
                "alert": {"signature_id": random.choice(sids), "signature": "banc", "category":
                          "Attempted Reconnaissance", "severity": 2}}) + "\n")
        f.flush()
        time.sleep(1)
PY
CHARGE_PIDS="$!"
python3 - "$JETON" "$DUREE" <<'PY' &
import sys, time, urllib.request
jeton, duree = sys.argv[1], float(sys.argv[2])
fin = time.time() + duree
while time.time() < fin:
    for route in ("/api/summary", "/api/sensors/status", "/api/alerts?page_size=20"):
        req = urllib.request.Request("http://127.0.0.1:5055" + route,
                                     headers={"Authorization": f"Bearer {jeton}"})
        urllib.request.urlopen(req).read()
    time.sleep(1)
PY
CHARGE_PIDS="$CHARGE_PIDS $!"
( sleep $(( DUREE / 3 )); for f in $(ls -d "$B"/cabinet/dossiers/2026/P0*/suivi.txt | head -300); do
    head -c 8192 /dev/urandom > "$f"; mv "$f" "$f.locked"; done ) &
CHARGE_PIDS="$CHARGE_PIDS $!"
python3 scripts/mesurer-ressources.py --duree "$DUREE" --etiquette charge "${MOTIFS[@]}" \
        | tee "$B/charge.json"
wait $CHARGE_PIDS      # seulement les générateurs de charge (les services tournent toujours)
sleep 3                # dernier passage du collecteur et de la corrélation

echo "== Suricata (lecture de pcap, toutes les règles CabinetShield)"
python3 tests/pcaps.py "$B/pcaps" > /dev/null
python3 - "$B" <<'PY'
import resource, subprocess, sys, glob, time
b = sys.argv[1]
t0 = time.time()
import os
os.makedirs(f"{b}/sx", exist_ok=True)
for pcap in sorted(glob.glob(f"{b}/pcaps/*.pcap")):
    subprocess.run(["suricata", "-c", "/etc/suricata/suricata.yaml", "-r", pcap, "-S", "config/suricata/local.rules", "-l", f"{b}/sx",
                    "-k", "none", "--set", "unix-command.enabled=no"], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
pic = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
print(f'{{"suricata_pic_rss_mo": {pic}, "pcaps": {len(glob.glob(b + "/pcaps/*.pcap"))}, '
      f'"duree_s": {time.time() - t0:.1f}}}')
PY

echo "== Bilan"
python3 - "$B/cs.db" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
print("alertes :", c.execute("SELECT COUNT(*), SUM(compteur) FROM alerts").fetchone(),
      "| incidents :", c.execute("SELECT COUNT(*) FROM incidents").fetchone()[0],
      "| endpoint :", c.execute("SELECT GROUP_CONCAT(signature_id || 'x' || compteur) FROM alerts "
                               "WHERE source = 'endpoint'").fetchone()[0])
PY
ls -la "$B/cs.db" | awk '{print "taille de la base :", $5, "octets"}'
