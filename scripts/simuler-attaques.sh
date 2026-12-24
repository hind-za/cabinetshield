#!/bin/bash
# CabinetShield : simulation d'attaques INOFFENSIVE, pour la démonstration et le banc d'essai.
#
#   sudo ./scripts/simuler-attaques.sh                      # les 4 scénarios, dans l'ordre
#   sudo ./scripts/simuler-attaques.sh ransomware           # un seul scénario
#   sudo ./scripts/simuler-attaques.sh --pause 8 tout       # 8 s entre les étapes (oral)
#   sudo ./scripts/simuler-attaques.sh --reseau-seul exfiltration
#
# Scénarios : reconnaissance, acces_distant, ransomware, exfiltration, tout.
#
# Pourquoi c'est sans danger :
# - Le « réseau » est fait de paquets fabriqués (tests/pcaps.py), rejoués sur l'interface de
#   test dummy0 : ils ne sortent jamais de la VM et ne visent aucun appareil réel.
# - Le « rançongiciel » ne chiffre rien d'existant : il crée ses propres fichiers fictifs dans
#   un sous-dossier dédié du dossier de DÉMONSTRATION, les remplace par du contenu aléatoire,
#   les renomme en .locked, puis supprime le tout. Il touche aussi un fichier appât fictif.
#   Le script refuse de s'exécuter si le dossier n'est pas le dossier de démonstration.
# Auteur : Hind Zabrati (étudiante B).
set -euo pipefail

DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
INTERFACE=dummy0
DOSSIERS=/srv/cabinet/dossiers
SIMULATION="$DOSSIERS/_simulation_cabinetshield"
APPAT="$DOSSIERS/!000_Comptabilite_patients_2026.xlsx"
PAUSE=4; RESEAU_SEUL=0; SCENARIO=tout

while [ $# -gt 0 ]; do
  case "$1" in
    --pause) PAUSE="$2"; shift 2 ;;
    --reseau-seul) RESEAU_SEUL=1; shift ;;
    reconnaissance|acces_distant|ransomware|exfiltration|tout) SCENARIO="$1"; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "Option ou scénario inconnu : $1 (voir --help)" >&2; exit 1 ;;
  esac
done
[[ "$PAUSE" =~ ^[0-9]+$ ]] || { echo "--pause attend un nombre de secondes" >&2; exit 1; }

titre() { printf '\n\033[1;36m=== %s ===\033[0m\n' "$*"; }
etape() { printf '  \033[1m→\033[0m %s\n' "$*"; }
attendre() { sleep "$PAUSE"; }
# Repères horaires lus par scripts/banc-essai.py (rien n'est affiché pendant une démonstration)
marque() { [ -z "${CS_BANC:-}" ] || echo "@$1"; }

# ---------------------------------------------------------------- vérifications
[ "$(id -u)" -eq 0 ] || { echo "À lancer avec sudo (rejeu réseau, dossier de démonstration)." >&2; exit 1; }
command -v tcpreplay >/dev/null || { echo "tcpreplay manquant : sudo apt install tcpreplay" >&2; exit 1; }
ip link show "$INTERFACE" >/dev/null 2>&1 || { echo "Interface $INTERFACE absente : sudo systemctl start cabinetshield-capture" >&2; exit 1; }
systemctl is-active --quiet suricata || echo "ATTENTION : Suricata ne tourne pas, rien ne sera détecté côté réseau." >&2
if [ "$RESEAU_SEUL" -eq 0 ]; then
  # Garde-fou : uniquement sur le dossier créé par creer-dossier-cabinet.py (patients fictifs)
  if ! grep -rqs --include='*.txt' "PATIENT FICTIF" "$DOSSIERS"; then
    echo "Refus : $DOSSIERS n'est pas le dossier de démonstration (patients fictifs)." >&2
    echo "Installer avec --demo, ou lancer avec --reseau-seul." >&2
    exit 1
  fi
fi

# ---------------------------------------------------------------- captures réseau
CAPTURES=$(mktemp -d /tmp/cs-simulation-XXXXXX)
nettoyer() { rm -rf "$CAPTURES"; rm -rf "$SIMULATION" 2>/dev/null || true; }
trap nettoyer EXIT
( cd "$DEPOT/tests" && python3 -c "import pcaps, sys; pcaps.ecrire(sys.argv[1])" "$CAPTURES" ) >/dev/null 2>&1 \
  || { echo "Génération des captures impossible (python3-scapy installé ?)" >&2; exit 1; }

rejouer() {   # rejouer <capture> <ce que voit le cabinet>
  etape "$2"
  marque "$1"
  tcpreplay -q -i "$INTERFACE" --topspeed "$CAPTURES/$1.pcap" >/dev/null 2>&1
  attendre
}

# ---------------------------------------------------------------- scénarios
reconnaissance() {
  titre "Repérage du réseau"
  rejouer balayage_ports "Un appareil inconnu (192.168.1.66) frappe à toutes les portes de l'échographe"
}

acces_distant() {
  titre "Prise de contrôle à distance"
  rejouer ssh_internet    "Une adresse d'Internet tente une connexion SSH sur le serveur du cabinet"
  rejouer rdp_internet    "Elle tente le bureau à distance (RDP) sur le poste d'accueil"
  rejouer rdp_force_brute "Puis essaie des mots de passe en rafale (12 tentatives)"
}

rancongiciel_poste() {
  etape "Sur le poste : un « rançongiciel » chiffre 25 fichiers fictifs"
  install -d -m 750 "$SIMULATION"
  for i in $(seq -w 1 25); do
    # Plus de 512 octets : en dessous, l'agent ne peut pas juger si un contenu est chiffré.
    for _ in $(seq 40); do echo "PATIENT FICTIF de simulation n°$i (aucune donnée réelle)"; done \
      > "$SIMULATION/compte-rendu-$i.txt"
  done
  sleep 3                                   # l'agent enregistre la référence des fichiers
  marque rancongiciel_poste
  for f in "$SIMULATION"/*.txt; do
    head -c 4096 /dev/urandom > "$f"        # contenu devenu aléatoire : « chiffré »
    mv "$f" "$f.locked"                     # extension typique d'un rançongiciel
  done
  printf 'Vos fichiers sont chiffres. (SIMULATION CabinetShield, aucun danger)\n' \
    > "$SIMULATION/LISEZ-MOI_RANCON.txt"
  attendre
  etape "Il touche un fichier appât (faux fichier placé exprès)"
  marque fichier_appat
  printf 'SIMULATION CabinetShield %s\n' "$(date -Is)" >> "$APPAT"
  attendre
}

ransomware() {
  titre "Rançongiciel"
  rejouer smb_internet "Une adresse d'Internet contacte le partage de fichiers Windows (SMB)"
  rejouer smbv1_actif  "Le serveur répond avec l'ancien protocole SMBv1 (celui de WannaCry)"
  rejouer smb_balayage "Le poste du secrétariat cherche des partages sur tout le réseau"
  rejouer rdp_interne  "Puis ouvre un bureau à distance vers le poste d'accueil"
  [ "$RESEAU_SEUL" -eq 1 ] || rancongiciel_poste
}

exfiltration() {
  titre "Fuite de données médicales"
  rejouer pacs_expose           "Une adresse d'Internet contacte le serveur d'images (PACS)"
  rejouer dicom_sortant         "L'échographe envoie des images (DICOM) vers l'extérieur"
  rejouer dicom_port_inhabituel "Puis encore, mais cachées sur le port 8443"
  rejouer hl7_sortant           "Le serveur envoie des messages de santé (HL7) vers l'extérieur"
}

DEBUT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
case "$SCENARIO" in
  tout) reconnaissance; acces_distant; ransomware; exfiltration ;;
  *) "$SCENARIO" ;;
esac
if [ -d "$SIMULATION" ]; then
  etape "Nettoyage : suppression des fichiers fictifs de la simulation"
  marque suppression
  rm -rf "$SIMULATION"                      # (l'agent le signale : « suppression massive »)
fi

titre "Terminé"
cat <<EOF
Simulation lancée à $DEBUT (UTC). Ouvrez l'interface : les incidents apparaissent en
1 à 2 secondes. Les règles d'exposition (SMB, RDP, SSH, DICOM depuis Internet) ne
se redéclenchent qu'une fois par heure pour une même adresse : c'est voulu.
EOF
