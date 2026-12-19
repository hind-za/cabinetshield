# Déploiement de CabinetShield (appliance Debian 13)

Une seule machine (la VM du projet, 8 Go) fait tout : Suricata, collecteur, API et interface,
agent endpoint. Mesures de ressources : `docs/mesures.md`.

## 1. Installer
Depuis le dépôt cloné sur la VM :

    sudo ./scripts/installer.sh --demo

| Option | Effet |
|---|---|
| (aucune) | installe ou met à jour ; idempotent, ne réécrit jamais le jeton ni la clé du journal |
| `--demo` | crée aussi un dossier médical fictif (`/srv/cabinet`) avec trois fichiers appâts |
| `--sans-auditd` | sans attribution des alertes fichiers (programme, utilisateur) |
| `--desinstaller` | retire les services ; garde données et clés (à supprimer à la main) |

Ce que fait le script, dans l'ordre : paquets Debian (suricata, python3-flask, auditd) ;
compte système dédié `cabinetshield-svc` (sans mot de passe ni connexion ; le script
refuse de réutiliser un compte humain) ; interface de capture `dummy0` recréée à chaque
démarrage avant Suricata (VM du projet) ; code dans `/opt/cabinetshield` ; secrets dans
`/etc/cabinetshield` (jeton de l'API et clé du journal, 32 octets aléatoires, mode 0640) ;
base et ancres dans `/var/lib/cabinetshield` (`chattr +a` sur `ancres.log`) ; règles Suricata
validées par `suricata -T` avant d'être activées ; règles auditd ; services systemd.

## 2. Services
| Unité | Rôle | Mémoire max |
|---|---|---|
| `cabinetshield-collecteur` | eve.json → alertes, puis corrélation | 128 Mo |
| `cabinetshield-api` | API REST et interface web (127.0.0.1:5000) | 128 Mo |
| `cabinetshield-endpoint` | agent (fichiers, authentifications) | 192 Mo |
| `cabinetshield-ancre.timer` | ancre du journal, toutes les heures | |
| `cabinetshield-retention.timer` | purge des alertes traitées de plus de 180 jours, 03:30 | |
| `cabinetshield-siem` (facultatif) | export CEF/syslog vers un SIEM, si `CS_SIEM` est renseigné (`docs/siem.md`) | 64 Mo |

Durcissement systemd (score `systemd-analyze security` : collecteur 1.0, agent 1.5, API 1.7,
« OK ») : `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, `ProtectKernel*`,
`RestrictAddressFamilies`, `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute`.
L'agent a en plus la seule capacité `CAP_DAC_READ_SEARCH` et `PrivateNetwork=yes`.

    systemctl status 'cabinetshield-*'
    journalctl -u cabinetshield-endpoint -f

## 3. Vérifier que tout fonctionne
    curl -s http://127.0.0.1:5000/api/health
    sudo cabinetshield-outils verifier-journal
    grep -c '^alert' /etc/suricata/rules/local.rules

Test de bout en bout (dossier de démonstration) : modifier un appât doit faire apparaître,
en moins de deux secondes, un incident « Rançongiciel » de score 85 dans l'interface.

    echo test | sudo tee -a '/srv/cabinet/dossiers/!000_Comptabilite_patients_2026.xlsx'

## 4. Accès à l'interface depuis Windows
L'API n'écoute que sur 127.0.0.1 : on y accède par un tunnel SSH, jamais en l'exposant.

    ssh -p 2222 -L 5000:127.0.0.1:5000 cabinetshield@127.0.0.1

puis http://127.0.0.1:5000 dans le navigateur, avec le jeton de `/etc/cabinetshield/jeton`.

## 5. Outils
    sudo cabinetshield-outils verifier-journal
    sudo cabinetshield-outils ancrer
    sudo cabinetshield-outils purger --jours 180 --journal-jours 1095 --simulation
    sudo cabinetshield-outils retrouver f-9f8e7d6c      # nom masqué -> fichier réel

## 6. Variables (`/etc/cabinetshield/environnement`)
`CS_DB`, `CS_ANCRES`, `CS_CLE_JOURNAL`, `CS_ENDPOINT_CONFIG`, `CS_HOME_NET` (réseau du
cabinet, par défaut les plages privées), `CS_CONSERVATION_JOURS` (180, alertes et incidents
traités), `CS_JOURNAL_JOURS` (1095, journal d'audit),
`CS_ADRESSES_APPAREIL` (adresses de la machine, pour relier alertes réseau et agent).
