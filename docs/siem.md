# Export vers un SIEM (`siem/`)

Un prestataire qui surveille plusieurs cabinets ne va pas ouvrir dix interfaces : il regroupe
toutes les alertes dans son **SIEM** (plateforme centrale de journaux : Kaspersky KUMA, Splunk,
Microsoft Sentinel, Wazuh, QRadar…). CabinetShield lui envoie ses alertes et ses incidents dans
un format que tous ces produits comprennent : **CEF** (Common Event Format) sur **syslog**.

## Activer
Dans `/etc/cabinetshield/environnement`, ajouter une ligne, puis relancer l'installeur :

    CS_SIEM=tcp://192.168.1.50:514          # ou udp://…:514, ou tls://siem.exemple:6514
    CS_SIEM_CA=/etc/cabinetshield/siem-ca.pem   # pour tls:// : autorité du certificat du SIEM

    sudo ./scripts/installer.sh

L'installeur active le service `cabinetshield-siem` et envoie un **message de test**
(« CabinetShield : test de connexion au SIEM ») à vérifier côté SIEM. À la main :

    cd /opt/cabinetshield && sudo -u cabinetshield-svc env $(grep -v '^#' /etc/cabinetshield/environnement | xargs) \
        python3 -m siem --db /var/lib/cabinetshield/cabinetshield.db --test

Au premier lancement, seules les **nouveautés** partent (pas l'historique) ; `--depuis-debut`
envoie aussi tout ce qui est déjà dans la base.

## Format d'un message
Une ligne syslog RFC 5424 par alerte ou incident (facilité `local4`, gravité syslog déduite de la
gravité CabinetShield : élevé → 3, moyen → 4, faible → 5, informatif → 6) :

    <163>1 2026-12-17T10:00:00Z cabinet-accueil cabinetshield - alerte - CEF:0|CabinetShield|CabinetShield|2.0|1000013|Bureau à distance (RDP) contacté depuis Internet|8|rt=1797501600000 externalId=alerte-12 cnt=1 dvchost=192.168.1.20 cat=acces_distant act=a_examiner msg=… cs1Label=mitre cs1=T1133 cs2Label=tactique cs2=TA0001 … src=198.51.100.7 dst=192.168.1.20 dpt=3389 proto=TCP

| Champ CEF | Alerte | Incident |
|---|---|---|
| Signature ID (en-tête) | numéro de la règle (`sid`) | `incident-<scénario>` |
| Nom (en-tête) | titre en français | titre de l'incident |
| Gravité (en-tête, 0-10) | informatif 1, faible 3, moyen 5, élevé 8 | score / 10 |
| `externalId` | `alerte-<id>` (le même à chaque mise à jour) | `incident-<id>` |
| `rt` | dernière détection (ms depuis 1970) | dernière mise à jour |
| `src`, `dst`, `dpt`, `proto` | alertes réseau | |
| `fname` | objet d'une alerte de l'agent (nom **masqué** pour un fichier patient) | |
| `dvchost`, `cat`, `act`, `cnt` | appareil, scénario, statut, nombre de détections | appareil, scénario, statut, nombre d'alertes |
| `cs1`…`cs5` | technique ATT&CK, tactique, source, incident, confiance | gravité, détail du score |
| `cn1` | | score (0-100) |

Une alerte qui change (répétée, traitée…) est **renvoyée** avec le même `externalId` : le SIEM
garde ainsi son état à jour.

## Garanties
- **Au moins une fois.** La position (dernière mise à jour envoyée) n'avance qu'après un envoi
  réussi. Un SIEM en panne ne fait rien perdre : tout part à son retour, une seule fois.
  En UDP, aucun accusé de réception n'existe : préférer TCP ou TLS.
- **Débit borné** : 500 alertes et 500 incidents au plus par passage (toutes les 5 s).
- **Pas d'injection.** Les champs sont échappés selon CEF (`\|`, `\=`, `\\`) et aucun retour à la
  ligne ne sort brut : un titre d'alerte fabriqué par un attaquant ne peut pas créer un faux
  second message dans le SIEM (test `test_pas_d_injection_de_ligne_syslog`).
- **Données de santé.** Les noms de fichiers patients sont déjà masqués dans la base ; l'export
  n'envoie que la version masquée. Pour un SIEM hors du cabinet, utiliser `tls://`.

## Sécurité du service
`cabinetshield-siem` est le **seul** service CabinetShield qui a accès au réseau ; le collecteur,
l'agent et l'API restent coupés du réseau ou limités à 127.0.0.1. Pour qu'il ne devienne pas une
porte de sortie :
- il ouvre la base en **lecture seule** (`mode=ro`) : il ne peut rien y modifier ;
- si `CS_SIEM` est une adresse IP, l'installeur ajoute `IPAddressDeny=any` et
  `IPAddressAllow=localhost <adresse du SIEM>` : le noyau bloque toute autre destination ;
- en `tls://`, le certificat du SIEM et son nom sont vérifiés : un faux SIEM est refusé
  (test `test_certificat_inconnu_refuse`) ;
- même durcissement systemd que les autres services, 64 Mo de mémoire au maximum.

## Côté SIEM (exemples)
- **Kaspersky KUMA** : créer un collecteur syslog (TCP ou UDP, port choisi) avec le normaliseur
  CEF fourni par KUMA.
- **Wazuh** : `<remote><connection>syslog</connection><protocol>tcp</protocol>…</remote>` puis un
  décodeur CEF.
- **Splunk** : entrée TCP/UDP de type `syslog`, extraction CEF par l'add-on CEF.

## Tests
`tests/test_siem.py` (13 tests) : échappement CEF, injection de ligne, destinations invalides,
envoi TCP, UDP et TLS vers un faux SIEM, refus d'un certificat inconnu, rien d'envoyé deux fois
(même après redémarrage), alerte modifiée renvoyée, SIEM en panne puis de retour sans perte,
premier lancement sans historique, base en lecture seule, lots bornés.
