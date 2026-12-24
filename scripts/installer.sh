#!/bin/bash
# CabinetShield : installation en appliance (Debian 13), à lancer depuis le dépôt.
#
#   sudo ./scripts/installer.sh            # installe ou met à jour (idempotent)
#   sudo ./scripts/installer.sh --demo     # + dossier médical simulé dans /srv/cabinet
#   sudo ./scripts/installer.sh --sans-auditd
#   sudo ./scripts/installer.sh --desinstaller   # retire les services (garde données et clés)
#
# Emplacements : code /opt/cabinetshield, configuration et secrets /etc/cabinetshield,
# base et ancres /var/lib/cabinetshield. Le jeton et la clé du journal ne sont jamais
# écrasés lors d'une mise à jour.
set -euo pipefail

DEPOT="$(cd "$(dirname "$0")/.." && pwd)"
OPT=/opt/cabinetshield
ETC=/etc/cabinetshield
VAR=/var/lib/cabinetshield
UTIL=cabinetshield-svc     # compte système dédié, jamais un compte humain
SERVICES="cabinetshield-collecteur cabinetshield-api cabinetshield-endpoint"
MINUTEURS="cabinetshield-ancre.timer cabinetshield-retention.timer"
DEMO=0; AUDITD=1; DESINSTALLER=0
for a in "$@"; do
  case "$a" in
    --demo) DEMO=1 ;;
    --sans-auditd) AUDITD=0 ;;
    --desinstaller) DESINSTALLER=1 ;;
    *) echo "Option inconnue : $a" >&2; exit 1 ;;
  esac
done

etape() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
[ "$(id -u)" -eq 0 ] || { echo "À lancer avec sudo." >&2; exit 1; }

if [ "$DESINSTALLER" -eq 1 ]; then
  etape "Arrêt et retrait des services"
  systemctl disable --now $SERVICES $MINUTEURS cabinetshield-siem 2>/dev/null || true
  rm -rf /etc/systemd/system/cabinetshield-siem.service.d
  rm -f /etc/systemd/system/cabinetshield-*.service /etc/systemd/system/cabinetshield-*.timer
  rm -f /etc/audit/rules.d/cabinetshield.rules
  command -v augenrules >/dev/null && augenrules --load || true
  systemctl daemon-reload
  echo "Services retirés. Conservés : $ETC (jeton, clé), $VAR (base, ancres), $OPT."
  exit 0
fi

etape "1. Paquets"
PAQUETS="python3 python3-flask suricata e2fsprogs"
[ "$AUDITD" -eq 1 ] && PAQUETS="$PAQUETS auditd"
MANQUANTS=""
for p in $PAQUETS; do dpkg -s "$p" >/dev/null 2>&1 || MANQUANTS="$MANQUANTS $p"; done
if [ -n "$MANQUANTS" ]; then apt-get update -q && apt-get install -y -q $MANQUANTS; else echo "déjà installés"; fi

etape "2. Compte de service « $UTIL »"
if id "$UTIL" >/dev/null 2>&1; then
  # Sécurité : ne jamais faire tourner les services sous un compte humain (connexion, sudo…).
  if [ "$(id -u "$UTIL")" -ge 1000 ] || id -nG "$UTIL" | grep -qw sudo; then
    echo "ERREUR : « $UTIL » est un compte humain ou administrateur ; abandon." >&2; exit 1
  fi
  echo "existe déjà (compte système)"
else useradd --system --user-group --home-dir "$VAR" --no-create-home --shell /usr/sbin/nologin "$UTIL"; echo "créé"; fi

etape "3. Code dans $OPT"
install -d -m 755 "$OPT"
for d in api collector commun endpoint outils siem web; do
  rm -rf "${OPT:?}/$d"; cp -a "$DEPOT/$d" "$OPT/$d"
done
install -d -m 755 "$OPT/docs" "$OPT/config"
cp -a "$DEPOT/docs/." "$OPT/docs/"
cp -a "$DEPOT/config/." "$OPT/config/"
find "$OPT" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$OPT"; chmod -R go-w "$OPT"
# Raccourci pour les outils (toujours exécutés sous le compte du service : un fichier de base
# créé par root rendrait la base inutilisable par les services)
cat > /usr/local/bin/cabinetshield-outils <<'EOF2'
#!/bin/sh
set -a; . /etc/cabinetshield/environnement; set +a
cd /opt/cabinetshield || exit 1
if [ "$(id -u)" -eq 0 ]; then
  # runuser transmet les variables chargées ci-dessus (ne pas les redécouper : la liste
  # d'adresses IP contient des espaces)
  exec runuser -u cabinetshield-svc -- python3 -m outils --db "$CS_DB" "$@"
fi
exec python3 -m outils --db "$CS_DB" "$@"
EOF2
chmod 755 /usr/local/bin/cabinetshield-outils

etape "4. Configuration et secrets dans $ETC"
install -d -m 750 -o root -g "$UTIL" "$ETC"
if [ ! -s "$ETC/jeton" ]; then
  python3 -c "import secrets; print(secrets.token_urlsafe(32))" > "$ETC/jeton"; echo "jeton créé"
fi
if [ ! -s "$ETC/cle-journal" ]; then
  python3 -c "import secrets; print(secrets.token_hex(32))" > "$ETC/cle-journal"; echo "clé du journal créée"
fi
chown root:"$UTIL" "$ETC/jeton" "$ETC/cle-journal"; chmod 640 "$ETC/jeton" "$ETC/cle-journal"
[ -f "$ETC/endpoint.toml" ] || install -m 640 -o root -g "$UTIL" "$DEPOT/config/endpoint.toml" "$ETC/endpoint.toml"
if [ ! -f "$ETC/environnement" ]; then
  cat > "$ETC/environnement" <<EOF
CS_DB=$VAR/cabinetshield.db
CS_ANCRES=$VAR/ancres-journal.log
CS_CLE_JOURNAL=$ETC/cle-journal
CS_ENDPOINT_CONFIG=$ETC/endpoint.toml
CS_HOME_NET=192.168.0.0/16,10.0.0.0/8,172.16.0.0/12
CS_CONSERVATION_JOURS=180
CS_JOURNAL_JOURS=1095
CS_ADRESSES_APPAREIL="$(hostname -I 2>/dev/null)"
# Export vers un SIEM (docs/siem.md) : décommenter, puis relancer l'installeur.
#CS_SIEM=tcp://192.168.1.50:514
EOF
  chmod 640 "$ETC/environnement"; chown root:"$UTIL" "$ETC/environnement"
fi

etape "5. Données dans $VAR (ancres en ajout seul)"
install -d -m 750 -o "$UTIL" -g "$UTIL" "$VAR"
ANCRES="$VAR/ancres-journal.log"
[ -f "$ANCRES" ] || install -m 640 -o "$UTIL" -g "$UTIL" /dev/null "$ANCRES"
# chattr +a : on ne peut qu'ajouter des lignes, même le propriétaire ne peut ni effacer ni
# réécrire le fichier (seul root peut retirer l'attribut, et auditd le trace).
chattr +a "$ANCRES" 2>/dev/null && echo "ancres en ajout seul" || echo "chattr indisponible (système de fichiers ?)"

if [ "$DEMO" -eq 1 ]; then
  etape "6. Dossier médical simulé (patients fictifs) et fichiers appâts"
  python3 "$DEPOT/scripts/creer-dossier-cabinet.py" --racine /srv/cabinet
  chown -R root:"$UTIL" /srv/cabinet; chmod -R g+rX /srv/cabinet
fi

etape "7. Règles Suricata"
install -m 644 "$DEPOT/config/suricata/local.rules" /etc/suricata/rules/local.rules
# Interface de capture : dummy0 si suricata.yaml l'utilise (VM du projet), créée à chaque démarrage
if grep -q "interface: dummy0" /etc/suricata/suricata.yaml; then
  install -m 644 "$DEPOT/deploy/systemd/cabinetshield-capture.service" /etc/systemd/system/
  install -d /etc/systemd/system/suricata.service.d
  printf '[Unit]\nRequires=cabinetshield-capture.service\nAfter=cabinetshield-capture.service\n' \
    > /etc/systemd/system/suricata.service.d/cabinetshield.conf
  systemctl daemon-reload
  systemctl enable --now cabinetshield-capture >/dev/null 2>&1 && echo "interface dummy0 prête"
fi
if suricata -T -c /etc/suricata/suricata.yaml >/dev/null 2>&1; then
  echo "règles valides"
  systemctl enable suricata >/dev/null 2>&1
  systemctl restart suricata && echo "Suricata démarré"
else
  echo "ATTENTION : suricata -T a échoué ; vérifiez /etc/suricata/suricata.yaml" >&2
fi

if [ "$AUDITD" -eq 1 ]; then
  etape "8. Règles auditd"
  install -m 640 "$DEPOT/config/auditd/cabinetshield.rules" /etc/audit/rules.d/cabinetshield.rules
  systemctl enable --now auditd >/dev/null 2>&1 || true
  augenrules --load >/dev/null && echo "$(auditctl -l | grep -c cs_) règle(s) CabinetShield chargée(s)"
  # Le service lit audit.log grâce au groupe adm (log_group de auditd.conf)
  sed -i 's/^log_group = root/log_group = adm/' /etc/audit/auditd.conf && systemctl restart auditd || true
fi

etape "9. Services systemd"
install -m 644 "$DEPOT"/deploy/systemd/cabinetshield-* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now cabinetshield-collecteur
sleep 2     # le collecteur crée ou migre la base avant l'API
systemctl enable --now cabinetshield-api cabinetshield-endpoint $MINUTEURS
systemctl restart $SERVICES

etape "10. Export vers le SIEM"
CS_SIEM=$(sed -n 's/^CS_SIEM=//p' "$ETC/environnement" | tail -1 | tr -d "\"'")
if [ -n "$CS_SIEM" ]; then
  # Le seul service qui a le réseau ne peut parler qu'au SIEM, si son adresse est une IP.
  HOTE_SIEM=$(python3 -c "import sys,urllib.parse as u; print(u.urlsplit(sys.argv[1]).hostname or '')" "$CS_SIEM")
  install -d /etc/systemd/system/cabinetshield-siem.service.d
  if python3 -c "import ipaddress,sys; ipaddress.ip_address(sys.argv[1])" "$HOTE_SIEM" 2>/dev/null; then
    printf '[Service]\nIPAddressDeny=any\nIPAddressAllow=localhost %s\n' "$HOTE_SIEM" \
      > /etc/systemd/system/cabinetshield-siem.service.d/destination.conf
    echo "réseau du service limité à $HOTE_SIEM"
  else
    rm -f /etc/systemd/system/cabinetshield-siem.service.d/destination.conf
    echo "destination donnée par un nom : réseau du service non limité à une adresse"
  fi
  systemctl daemon-reload
  systemctl enable cabinetshield-siem >/dev/null 2>&1
  systemctl restart cabinetshield-siem
  ( set -a; . "$ETC/environnement"; set +a
    cd "$OPT" && runuser -u "$UTIL" -- python3 -m siem --db "$VAR/cabinetshield.db" --test ) || echo "ATTENTION : SIEM injoignable pour l'instant" >&2
else
  systemctl disable --now cabinetshield-siem >/dev/null 2>&1 || true
  echo "désactivé (renseigner CS_SIEM dans $ETC/environnement pour l'activer)"
fi

etape "Terminé"
systemctl --no-pager --lines=0 status $SERVICES | grep -E "●|Active:"
cat <<EOF

Interface : depuis le PC, ouvrir un tunnel SSH puis http://localhost:5000
  ssh -p 2222 -L 5000:127.0.0.1:5000 <compte>@127.0.0.1
Jeton :            sudo cat $ETC/jeton
Journal intègre ?  sudo cabinetshield-outils verifier-journal
Fichier masqué ?   sudo cabinetshield-outils retrouver f-1a2b3c4d
Journaux :         journalctl -u 'cabinetshield-*' -f
EOF
