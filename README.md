# CabinetShield

**Détection d'intrusions pour les petits cabinets médicaux.** CabinetShield surveille le réseau et
le poste où il est installé, regroupe les alertes en incidents compréhensibles, et dit au personnel
quoi faire dans les 15 premières minutes.

Projet personnel de **Imane Arrach** et **Hind Zabrati**, étudiantes ingénieures à la FST
Marrakech, mené en dehors des cours pour pratiquer la détection d'intrusions de bout en bout.

![Liste des incidents, triés par score de risque (données fictives)](docs/images/incidents.png)

## Pourquoi
Un cabinet médical garde des données de santé, mais n'a en général ni informaticien ni équipe de
sécurité. Les outils existants produisent des alertes techniques que personne sur place ne sait
lire. CabinetShield répond à trois questions simples : **que se passe-t-il, est-ce grave, que
faire maintenant ?**

## Ce qu'il fait
- **Réseau** : 16 règles Suricata pour les risques d'un cabinet (bureau à distance ou partage de
  fichiers ouvert sur Internet, images DICOM ou messages HL7 envoyés dehors, balayage de ports…).
- **Poste** : un agent avec 19 détections (fichiers appâts, chiffrement en masse, clé SSH ajoutée,
  mots de passe essayés en rafale, outil de sécurité arrêté…).
- **Incidents** : les alertes d'une même attaque sont réunies, avec un score de 0 à 100 expliqué
  ligne par ligne et les techniques MITRE ATT&CK correspondantes.
- **Plans de réponse** imprimables pour 4 scénarios : repérage, prise de contrôle à distance,
  rançongiciel, fuite de données.
- **Journal d'audit** chaîné (HMAC) : modifier ou effacer une ligne se voit.
- **Loi 09-08** : noms de patients masqués, durées de conservation limitées, dossier CNDP préparé.
- **Export SIEM** facultatif (CEF sur syslog).

CabinetShield **détecte et alerte, il ne bloque rien** : une coupure à tort pourrait gêner les soins.

![Incident « Rançongiciel » et son plan de réponse (données fictives)](docs/images/incident-rancongiciel.png)

## Architecture
```mermaid
flowchart TD
    R[Réseau du cabinet] -->|copie du trafic| S[Suricata<br/>16 règles]
    P[Poste surveillé] --> A[Agent endpoint<br/>19 détections]
    S -->|eve.json| C[Collecteur]
    C --> B[(SQLite<br/>alertes, incidents, journal)]
    A --> B
    B --> API[API REST<br/>127.0.0.1:5000]
    API -->|tunnel SSH + jeton| W[Interface web]
    B -.->|facultatif| X[SIEM du prestataire]
```

Tout tient sur une seule machine Debian 13. Python (bibliothèque standard et Flask), Suricata et
SQLite viennent des paquets Debian ; l'interface est en JavaScript, sans dépendance externe.

| Dossier | Contenu |
|---|---|
| `config/` | Règles Suricata et auditd, configuration de l'agent |
| `collector/` | Lecture des alertes Suricata, regroupement en incidents |
| `endpoint/` | Agent installé sur le poste |
| `commun/` | Catalogue des détections, journal d'audit |
| `api/`, `web/` | API REST et interface |
| `siem/`, `outils/` | Export SIEM, outils d'administration |
| `scripts/`, `tests/` | Installation, simulation, mesures, tests |

## Résultats mesurés
Mesures faites sur la VM du projet (Debian 13, 4 vCPU, 8 Go), avec des attaques **simulées**.

| Mesure | Résultat | Détail |
|---|---|---|
| Étapes d'attaque détectées | 15 sur 15 | [banc d'essai](docs/banc-essai.md) |
| Délai jusqu'à l'API | médiane 1,0 s, maximum 1,5 s | [banc d'essai](docs/banc-essai.md) |
| Faux positifs | aucun en 15 minutes sans attaque | [banc d'essai](docs/banc-essai.md) |
| Mémoire, Suricata compris | 168 Mo | [mesures](docs/mesures.md) |

## Installer
Sur une machine Debian 13, depuis le dépôt cloné :

```bash
sudo ./scripts/installer.sh --demo    # --demo : ajoute un dossier médical fictif
```

L'interface n'est jamais exposée sur le réseau. On y accède par un tunnel SSH :

```bash
ssh -L 5000:127.0.0.1:5000 <compte>@<machine>
```

Ouvrir ensuite <http://localhost:5000> et entrer le jeton affiché par
`sudo cat /etc/cabinetshield/jeton`. Options et services : [déploiement](docs/deploiement.md).

## Essayer
**Simuler les 4 attaques** sur une installation `--demo`. Rien ne sort de la machine et aucun
fichier réel n'est touché :

```bash
sudo ./scripts/simuler-attaques.sh
```

**Voir seulement l'interface**, sans installation ni Suricata, avec des données fictives
(`python3-flask` nécessaire) :

```bash
python3 scripts/creer-base-demo.py --db /tmp/demo.db
CS_TOKEN=jeton-de-demonstration-uniquement-0123456789 CS_ANCRES=/tmp/demo.db.ancres \
  python3 -m api --db /tmp/demo.db
```

**Lancer les tests** (Linux ; ceux des règles sont sautés si Suricata est absent) :

```bash
python3 -m unittest discover -s tests
```

## Limites connues
- L'agent fonctionne sous **Linux seulement**, et un seul poste est surveillé.
- Les attaques du banc d'essai sont fabriquées par nous ; l'outil n'a pas été essayé dans un vrai
  cabinet.
- Pas d'alerte par e-mail ou SMS : il faut regarder l'interface.
- Un seul jeton d'accès : le journal ne distingue pas les personnes.
- Le contenu du trafic chiffré n'est pas visible, seulement les adresses, ports et volumes.

## Documentation
| Sujet | Document |
|---|---|
| Détections et couverture ATT&CK | [couverture.md](docs/couverture.md) |
| Agent endpoint | [endpoint.md](docs/endpoint.md) |
| Incidents et score | [correlation.md](docs/correlation.md) |
| Journal d'audit | [journal-audit.md](docs/journal-audit.md) |
| Plans de réponse | [plans-reponse.md](docs/plans-reponse.md) |
| Conformité loi 09-08 | [cndp/](docs/cndp/README.md) |
| API | [api.md](docs/api.md), [contrat-s5.md](docs/contrat-s5.md) |
| Export SIEM | [siem.md](docs/siem.md) |
| Rapport technique | [partie-technique.md](docs/rapport/partie-technique.md) |

## Utilisation responsable
N'utilisez la simulation et la surveillance que sur des machines et des réseaux qui vous
appartiennent ou pour lesquels vous avez une autorisation écrite.
