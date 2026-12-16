# Ressources consommées (mesures réelles)

Contrainte du projet : **une seule VM, 8 Go de RAM au maximum**. Ces chiffres sont mesurés,
pas estimés, et reproductibles :

    ./scripts/banc-ressources.sh 60          # sans root ; résultats dans /tmp/banc

## Conditions
- VM Debian 13.7, 4 vCPU, 7 947 Mo de RAM, Python 3.13.5, Suricata 7.0.10, SQLite 3.46.1.
- Mesure le 16/12/2026, branche `a/lot-a`, par lecture de `/proc/<pid>/stat` et `status`
  (`scripts/mesurer-ressources.py`, échantillon chaque seconde pendant 60 s).
- CPU en % **d'un seul cœur** (100 % = un cœur occupé en permanence ; la VM en a 4).
- Dossier simulé de 500 patients (`creer-dossier-cabinet.py`), 3 appâts.

## Résultats
| Processus | Repos : RAM | Repos : CPU | Charge : RAM | Charge : CPU |
|---|---|---|---|---|
| Collecteur + corrélation | 21,9 Mo | 0,07 % | 24,9 Mo | 5,02 % |
| API + interface | 34,1 Mo | 0,05 % | 37,1 Mo | 1,95 % |
| Agent endpoint | 25,0 Mo | 0,05 % | 25,1 Mo | 2,03 % |
| journalctl (lancé par l'agent) | 9,4 Mo | 0,00 % | 9,4 Mo | 0,00 % |
| **Total CabinetShield** | **90,4 Mo** | **0,17 %** | **96,5 Mo** | **9,0 %** |
| Suricata (lecture de pcap, 13 captures, toutes les règles) | | | pic 72 Mo | |

**Charge** (60 s, volontairement bien au-delà d'un cabinet réel) : 100 alertes Suricata par
seconde (6 000 au total, sur 8 règles et ~60 adresses), l'interface qui interroge 3 routes de
l'API chaque seconde, et un rançongiciel simulé qui chiffre et renomme 300 fichiers patients.

Bilan de la charge : 6 632 événements regroupés en 4 043 alertes et 239 incidents ; l'attaque
sur les fichiers donne 3 alertes agrégées (contenu aléatoire ×300, nom de rançongiciel ×317,
modifications en masse ×15) au lieu de plusieurs centaines ; base de 4,4 Mo.

## Lecture
- CabinetShield (hors Suricata) occupe **moins de 100 Mo, soit 1,2 % des 8 Go**, et reste à
  **9 % d'un cœur** sous une charge extrême. Les plafonds systemd (`MemoryMax` 128/128/192 Mo)
  laissent une marge de 3 à 7 fois la consommation mesurée.
- Mémoire disponible sur la VM pendant la charge : 7 458 Mo.
- **Suricata en écoute réelle consomme davantage** qu'en lecture de pcap (tampons de capture
  af-packet, tables de flux) : à mesurer sur le service (voir ci-dessous), c'est le chiffre
  qui manque pour conclure sur les 8 Go.

## Mesure de Suricata en direct (demande sudo)
    sudo systemctl start suricata
    sleep 120
    sudo python3 scripts/mesurer-ressources.py --services --duree 300 --etiquette direct

À reporter ici : RSS moyen et pic de Suricata, au repos puis pendant un `nmap` depuis une
autre machine.
