# CabinetShield : conception technique

*Rédaction : Imane Arrach (capteur et backend). Interface, conformité et banc d'essai : Hind
Zabrati, voir `docs/interface.md`, `docs/cndp/` et `docs/banc-essai.md`. Tous les chiffres ci-dessous sont mesurés sur la
VM du projet le 16/12/2026 ; les commandes pour les reproduire sont indiquées.*

---

## 1. Architecture

CabinetShield est une **appliance** : une seule machine Debian 13 (la VM du projet, 8 Go de RAM
au maximum) qui surveille le réseau d'un cabinet médical et le poste sur lequel elle tourne, et
présente le résultat dans une interface web compréhensible par du personnel non informaticien.

```
 Réseau du cabinet                             Poste surveillé
       | (copie du trafic)                            |
       v                                              v
+------------+ eve.json +---------------+   +-------------------+
| Suricata   |--------->| Collecteur    |   | Agent endpoint    |
| (IDS,      |          | + corrélation |   | inotify, journald |
| 16 règles) |          +---------------+   | auditd, appâts    |
+------------+                              +-------------------+
                                |                     |
                                v                     v
                          +-----------------------------------+
                          |  SQLite (mode WAL)                |
                          |  alertes · incidents · capteurs   |
                          |  journal d'audit chaîné (HMAC)    |
                          +-----------------------------------+
                                            |
                                            v
                          +-----------------------------------+
                          |  API REST Flask (127.0.0.1:5000)  |
                          |  jeton Bearer · en-têtes CSP      |
                          +-----------------------------------+
                                            |  tunnel SSH
                                            v
                               Interface web (navigateur)
```

| Composant | Rôle | Code |
|---|---|---|
| Suricata 7.0.10 | Détecte les attaques dans le trafic réseau (16 règles propres au cabinet) | `config/suricata/local.rules` |
| Collecteur | Lit `eve.json`, classe et déduplique les alertes, les regroupe en incidents | `collector/` |
| Agent endpoint | Surveille fichiers patients, appâts, fichiers système, clés SSH, connexions | `endpoint/` |
| Catalogue | Source unique : gravité, explication, action, technique ATT&CK de chaque détection | `commun/catalogue.py` |
| Base SQLite | Stockage local, sans serveur (mode WAL : lecture et écriture simultanées) | `docs/schema.sql` |
| API REST | Accès authentifié aux alertes, incidents, appareils, couverture, journal | `api/` |
| Outils | Vérification du journal, ancres, purge, retrouver un fichier masqué | `outils/` |
| Export SIEM (facultatif) | Envoie alertes et incidents au SIEM du prestataire (CEF sur syslog : Kaspersky KUMA, Splunk, Sentinel, Wazuh…) | `siem/` |

**Pourquoi une seule machine et SQLite ?** Un cabinet n'a ni administrateur ni serveur. Une base
sans serveur, un seul fichier, sauvegardable par simple copie, suffit pour quelques milliers
d'alertes par mois ; la mesure (section 9) montre que l'ensemble tient dans 168 Mo.

**Versions** (`docs/versions.txt`) : Debian 13.7, Python 3.13.5 (bibliothèque standard + Flask),
Suricata 7.0.10, SQLite 3.46.1. Aucune dépendance téléchargée hors des paquets Debian.

---

## 2. Détection réseau (Suricata)

Suricata écoute en mode `af-packet`. Sur la VM, le trafic est rejoué sur une interface de test
`dummy0` (recréée à chaque démarrage par `cabinetshield-capture.service`) ; dans un vrai cabinet,
on la remplace par le port miroir du commutateur.

Les 16 règles visent les menaces propres à un cabinet médical :

| Famille | sid | Ce qui est détecté |
|---|---|---|
| Partage de fichiers (SMB, 445) | 1000010-12 | SMB ouvert sur Internet, un poste qui parcourt de nombreux partages, serveur SMBv1 (protocole de WannaCry) |
| Bureau à distance (RDP, 3389) | 1000013-15 | RDP exposé sur Internet, tentatives répétées, RDP entre postes internes (propagation) |
| SSH | 1000002, 1000016 | SSH depuis Internet, tentatives répétées |
| Imagerie médicale (DICOM 104/11112) | 1000017-19 | Images envoyées hors du cabinet, association DICOM sur un port inhabituel, PACS exposé |
| Dossiers de santé (HL7, 2575) | 1000020 | Messages HL7 vers l'extérieur |
| Exfiltration | 1000021 | Plus de 100 Mo envoyés vers l'extérieur sur une seule connexion |
| Repérage | 1000001, 1000022 | Ping, balayage de ports |
| Contrôle à distance | 1000003 | Connexion sortante vers un port de contrôle à distance |

**Choix de conception.**
- **Contenu, pas seulement le port.** La règle 1000018 reconnaît une association DICOM par son
  contenu (`01 00` puis l'identifiant `1.2.840…`) : un attaquant qui déplace DICOM sur le port 8443
  est quand même vu.
- **Limites anti-répétition.** Les règles d'exposition (`threshold: type limit`) n'alertent qu'une
  fois par source et par heure (par jour pour SMBv1) : une attaque qui dure ne noie pas
  l'interface. Les règles de force brute utilisent un seuil (`type both`, 10 tentatives en 60 s).
- **`$HOME_NET`** distingue l'intérieur du cabinet de l'extérieur : « vers l'extérieur » et
  « depuis Internet » ont un sens précis.
- **Validées avant activation** : l'installeur lance `suricata -T` ; une règle invalide n'est
  jamais chargée.

Tests : `tests/test_regles_suricata.py` rejoue 13 captures fabriquées (`tests/pcaps.py`, 12
attaques et un trafic normal) dans Suricata et vérifie, pour chacune, les alertes exactes attendues.

---

## 3. Agent endpoint

Suricata voit le réseau, mais pas un fichier chiffré sur le disque, une connexion réussie avec
un mot de passe volé ou une clé SSH ajoutée. L'agent (Python, bibliothèque standard seule)
comble ce manque : 19 détections (sid 9000001-9000019).

| Capteur | Méthode | Exemples de détections |
|---|---|---|
| Dossiers patients | inotify + contrôle complet toutes les 15 min | modifications en masse, contenu devenu aléatoire (chiffrement), nom de rançongiciel, suppressions en masse, activité hors des heures d'ouverture |
| Fichiers appâts | inotify (ouverture, écriture, suppression) | appât modifié, supprimé, ouvert |
| Fichiers système | empreinte SHA-256 | `/etc/passwd`, sudoers, unités systemd, tâches cron |
| Clés SSH | empreintes des clés autorisées | nouvelle clé (porte dérobée) |
| Connexions | journald (sinon `auth.log`) | force brute, succès après échecs, sudo refusé, compte créé, service de sécurité arrêté |
| Attribution | auditd (facultatif) | ajoute « quel programme, quel utilisateur » aux alertes fichiers |

**Choix de conception.**
1. **Fichiers appâts.** Des fichiers au nom attirant (`!000_Comptabilite_patients_2026.xlsx`) que
   personne n'ouvre normalement. Un rançongiciel parcourt les dossiers dans l'ordre alphabétique :
   il les touche en premier. Signal quasi sans faux positif, détecté en 0,5 s (section 9).
2. **Entropie mesurée.** Un fichier chiffré a un contenu aléatoire : entropie au-dessus de
   7,2 bits/octet avec une hausse d'au moins 1,5 par rapport à la référence. Les formats déjà
   compressés (PDF, DOCX, JPEG, DICOM) sont exclus, sinon chaque radio alerterait.
3. **Pas de faux positif au démarrage** : la première passe construit la référence en silence ;
   un changement fait pendant que l'agent était arrêté est rattrapé au redémarrage (constaté
   pendant les tests de l'installation réelle).
4. **Une alerte par attaque, pas par fichier** : 300 fichiers chiffrés donnent une alerte avec un
   compteur de 300. Les imports massifs (300 images DICOM nouvelles) ne déclenchent rien : seuls
   les fichiers déjà existants comptent.
5. **Renommages suivis** grâce au « cookie » inotify qui relie l'ancien et le nouveau nom :
   `suivi.txt → suivi.txt.locked` est comparé à l'original.
6. **Robustesse.** File inotify saturée → contrôle complet ; positions de lecture de journald et
   d'auditd conservées : rien n'est perdu ni compté deux fois après un redémarrage.

Tests : `tests/test_endpoint.py`, dont 12 tests d'intégration sur un vrai dossier avec inotify
(rançongiciel simulé, import massif sans alerte, clé SSH, changement pendant l'arrêt).

---

## 4. Du signal à l'information : catalogue, déduplication, gravité

- **Catalogue unique** (`commun/catalogue.py`) : pour chaque détection, un titre en français, une
  gravité (informatif, faible, moyen, élevé), une confiance, une explication « ce qui s'est
  passé », une action « ce que vous pouvez faire », le scénario et la technique ATT&CK. Le
  collecteur, l'agent et l'API lisent la même source : pas d'incohérence possible.
- **Déduplication.** Une alerte réseau est identifiée par `sid | source | destination | port de
  destination` (le port source change à chaque connexion) ; une alerte de l'agent par
  `sid | appareil | objet`. Une répétition incrémente `compteur` au lieu de créer une ligne.
- **Réouverture.** Une alerte « traitée » qui revient repasse « à examiner », ouvre un nouvel
  incident et laisse une trace dans le journal d'audit.

---

## 5. Corrélation en incidents et score de risque

Le personnel d'un cabinet ne lira pas 40 alertes ; il lira « 2 incidents : prise de contrôle du
poste d'accueil (score 82), repérage du réseau (score 32) ».

**Regroupement.** Une alerte rejoint l'incident ouvert du même **scénario** (repérage, accès à
distance, rançongiciel, exfiltration) sur le même **appareil**, vu dans les 72 dernières heures.
L'agent publie ses adresses IP : une alerte Suricata sur `192.168.1.20` rejoint donc l'incident
du poste `cabinet-accueil`. C'est ce qui permet la **corroboration** réseau + poste.

**Score (0-100), expliqué ligne par ligne :**

| Étape | Calcul |
|---|---|
| Valeur d'une alerte | poids de la gravité (0 / 8 / 20 / 40) × confiance (1 ; 0,8 ; 0,5) × répétition (×1 à ×1,5, logarithmique) |
| Rendements décroissants | la plus forte compte entièrement, la 2e pour moitié, la 3e pour un quart… |
| Progression | +10 par étape du scénario observée au-delà de la première |
| Corroboration | +15 si le réseau **et** le poste voient l'attaque |
| Fichier appât | score porté à 85 au minimum |

Gravité de l'incident : ≥ 70 élevé, ≥ 40 moyen, ≥ 15 faible.

**Exemple** : SSH depuis Internet (Suricata) puis connexion réussie après échecs (agent) sur le
même poste : 40 + 10 (2e alerte, 20/2) + 10 (2 étapes) + 15 (corroboration) = **75, élevé**.

**Pourquoi des rendements décroissants ?** Sans eux, trente alertes « faibles » de balayage
(8 points chacune) atteindraient 100 : un inventaire réseau légitime passerait pour une attaque
critique. Avec, elles restent sous 16.

**Jamais une boîte noire.** Chaque contribution est enregistrée (`score_detail`) et affichée ;
une même détection vue sur plusieurs adresses forme une seule ligne, et au-delà de 100 une ligne
« Score plafonné à 100 » garantit que la somme affichée égale toujours le score.

Tests : `tests/test_correlation.py` (17 tests : regroupement, fenêtre de 72 h, réouverture,
corroboration via les alias, plancher appât, rendements décroissants, cohérence du détail).

---

## 6. Correspondance avec MITRE ATT&CK

Chaque détection est rattachée à une technique de la matrice ATT&CK Enterprise : **35 détections
(16 réseau, 19 poste), 20 techniques, 4 scénarios**. Le tableau complet (`docs/couverture.md`) est
**généré** depuis le catalogue (`scripts/generer-couverture.py`) : il ne peut pas diverger du code.

Les identifiants ont été vérifiés un par un le 16/12/2026 sur la version **v20.1**, qui a
réorganisé la défense : la désactivation d'outils de sécurité est passée de T1562.001 à
**T1685**, sous la nouvelle tactique **TA0112** (Defense Impairment). CabinetShield utilise les
identifiants à jour.

La même table alimente la route `/api/couverture`, qui liste aussi **ce que CabinetShield ne
détecte pas** (7 limites : trafic chiffré, hameçonnage, abus par une personne autorisée,
appareils sans agent, trafic hors du port miroir, logiciel médical hébergé, attaquant
administrateur) : un outil de sécurité honnête affiche ses limites.

---

## 7. Journal d'audit inviolable

Question attendue : *« si un employé passe une alerte en traitée pour cacher quelque chose, puis
efface la ligne du journal, comment le voyez-vous ? »*

| Protection | Ce qu'elle empêche | Qui elle arrête |
|---|---|---|
| Déclencheurs SQLite | `UPDATE` et `DELETE` sur le journal | erreur, outil SQL, employé curieux |
| Chaîne HMAC-SHA-256 | modifier, supprimer ou insérer une ligne sans que la vérification échoue | quelqu'un qui a le fichier `.db` mais pas la clé |
| Ancres horaires dans un fichier en ajout seul (`chattr +a`) | tronquer la fin ou recalculer toute la chaîne | quelqu'un qui a aussi la clé, mais pas root |

Chaque ligne contient l'empreinte de la précédente :
`empreinte = HMAC-SHA-256(clé, [empreinte_prec, horodatage, acteur, action, alerte, détail])`.
Modifier une ligne casse le lien avec la suivante ; sans la clé (32 octets aléatoires, lisible
par le seul service), impossible de recalculer.

**Écriture atomique** : trois processus écrivent dans le journal. Lire la dernière empreinte puis
insérer, en deux requêtes, laisserait deux lignes avec le même prédécesseur. Les deux sont faits
en une seule requête `INSERT … SELECT` avec une fonction SQL : SQLite la rend atomique (test
avec deux processus concurrents).

Sont journalisés : changements de statut, connexions refusées à l'API, création d'incidents,
réouvertures, démarrage et arrêt de l'agent, purges, migrations.
Vérification : `sudo cabinetshield-outils verifier-journal` (code de sortie 2 si altéré) ou
`GET /api/journal/verification`.

**Limite** : un attaquant root peut retirer `chattr +a` et tout réécrire ; on ne le détecte que si
les ancres ont été copiées ailleurs (amélioration proposée : les envoyer chaque jour au prestataire).

---

## 8. Sécurité de l'appliance elle-même

Un outil de sécurité mal protégé devient une porte d'entrée. Mesures appliquées :

**Moindre privilège.**
- Les services tournent sous un **compte système dédié** `cabinetshield-svc` (uid 988, sans mot de
  passe, sans shell, sans groupe supplémentaire). L'installeur refuse de réutiliser un compte humain.
- L'agent n'a que la capacité `CAP_DAC_READ_SEARCH` (lire sans modifier) et **aucun accès réseau**
  (`PrivateNetwork=yes`) : il ne peut ni modifier un dossier patient, ni envoyer ce qu'il lit.
- Secrets dans `/etc/cabinetshield` (mode 0640), données dans `/var/lib/cabinetshield` (0750).

**Durcissement systemd** : `NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`,
`ProtectKernel*`, `RestrictAddressFamilies`, `SystemCallFilter=@system-service`,
`MemoryDenyWriteExecute`, plafond mémoire (`MemoryMax`). Score `systemd-analyze security` :
collecteur 1.0, agent 1.5, API 1.7 sur 10, niveau « OK » (plus c'est bas, mieux c'est).

**API.**
- Écoute uniquement sur `127.0.0.1` : on y accède par un **tunnel SSH**, jamais en l'exposant.
- Jeton Bearer aléatoire, comparé en temps constant (`hmac.compare_digest`) ; un jeton trop court
  empêche le démarrage ; chaque refus est journalisé.
- En-têtes `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` ;
  paramètres validés et requêtes SQL paramétrées (`?`), jamais concaténées.
- Protection XSS testée : la base de démonstration contient une alerte piège dont le titre
  contient `<script>` et `<img onerror>` ; l'interface doit l'afficher comme du texte.

**Export vers un SIEM.** Un prestataire qui surveille plusieurs cabinets centralise leurs
alertes dans son SIEM. Le service facultatif `cabinetshield-siem` les lui envoie au format
**CEF sur syslog** (UDP, TCP ou TLS avec vérification du certificat). C'est le seul service
qui a accès au réseau ; il ouvre la base en lecture seule et, si la destination est une adresse
IP, le noyau lui interdit toute autre destination (`IPAddressDeny=any`,
`IPAddressAllow=<SIEM>`). Envoi « au moins une fois » : un SIEM en panne ne fait rien perdre.
Les champs sont échappés : un titre d'alerte fabriqué par un attaquant ne peut pas injecter un
faux message dans le SIEM. Détail : `docs/siem.md`.

**Données de santé (loi 09-08).** Un nom de fichier patient n'est jamais écrit en clair :
`dossiers/BENNANI Fatima/cr.pdf` devient `dossiers/[d-1a2b3c4d]/[f-9f8e7d6c].pdf` (HMAC tronqué).
Le prestataire peut retrouver le vrai fichier sur la machine, avec root :
`cabinetshield-outils retrouver f-9f8e7d6c`. Les alertes traitées sont purgées après 180 jours
(`cabinetshield-retention.timer`).

---

## 9. Validation

### Tests automatiques
**174 tests** (`python3 -m unittest discover -s tests`), dont 3 demandent Suricata et sont sautés
s'il est absent. Ils couvrent l'export SIEM (faux SIEM en UDP, TCP et TLS), la conformité loi 09-08
(références masquées, conservation du journal, droit d'accès), l'interface, l'installeur,
l'API (authentification, pagination, validation, XSS), le collecteur, la corrélation, l'agent (dont
inotify réel), le journal d'audit (falsifications, concurrence, migration) et les règles Suricata
(13 captures rejouées). Les tests forcent le mode « sans clé » du journal : ils ne dépendent pas
de la machine sur laquelle ils tournent.

### Test de bout en bout sur l'installation réelle
`sudo python3 scripts/tester-installation.py` : services systemd en marche, attaques rejouées sur
l'interface de capture, résultat lu par l'API comme le ferait l'interface.

| Cas | Résultat | Délai de détection |
|---|---|---|
| Fichier appât modifié (agent) | détecté | **0,5 s** |
| 12 attaques réseau (SMB, RDP, SSH, DICOM, HL7, balayage) | 12 détectées | **0,6 à 1,2 s** |
| Trafic normal | **aucune alerte** (pas de faux positif) | |
| **Total** | **14 / 14 cas conformes** | |

Au même moment : journal d'audit intègre (mode HMAC), 4 capteurs sur 4 actifs, incident
« Rançongiciel » au score 100 en tête de liste.

Le premier passage de ce test a aussi servi à **trouver et corriger des défauts** : un champ
manquant dans la liste des alertes de l'API, des tests qui dépendaient de la clé de la machine,
une fenêtre de temps qui comptait les alertes du cas précédent, et deux tests lancés en même
temps qui se faussaient (désormais interdit par un verrou).

### Ressources (contrainte : une VM, 8 Go)
Mesure par lecture de `/proc`, `scripts/mesurer-ressources.py` (reproductible sans root).

| | RAM | CPU (% d'un cœur) |
|---|---|---|
| Installation réelle au repos, Suricata compris | **168 Mo** | 3,6 % |
| Pendant le test de bout en bout | 168 Mo | 4,8 % |
| Charge extrême (100 alertes/s, rançongiciel sur 300 fichiers, interface qui interroge l'API chaque seconde), hors Suricata | 96,5 Mo | 9,0 % |

**L'ensemble occupe 2,1 % des 8 Go** ; les plafonds systemd laissent une marge de 3 à 7 fois la
consommation mesurée. Détail : `docs/mesures.md`.

---

## 10. Déploiement

Une commande, idempotente (relancée, elle met à jour sans toucher au jeton, à la clé ni aux
données) :

    sudo ./scripts/installer.sh --demo

Elle installe les paquets Debian, crée le compte de service, copie le code dans
`/opt/cabinetshield`, génère les secrets, valide les règles Suricata, charge les règles auditd et
active 5 unités systemd (collecteur, API, agent, ancre horaire, purge quotidienne) plus l'unité
de capture. `--demo` crée un dossier médical fictif avec trois fichiers appâts. Guide complet :
`docs/deploiement.md`.

---

## 11. Limites et améliorations

| Limite | Conséquence | Amélioration proposée |
|---|---|---|
| Trafic chiffré (HTTPS, SMB3 chiffré) | contenu invisible ; seuls les ports, volumes et destinations sont analysés | corréler avec l'agent (déjà fait pour SSH) |
| Attaquant root sur l'appliance | peut arrêter les services et réécrire le journal | arrêt détecté (9000017) ; envoyer les ancres hors de la machine |
| Débit d'un vrai cabinet non mesuré | pas de port miroir sur la VM | mesure sur site, réglage des tampons Suricata |
| Seuils de l'agent (20 fichiers / 60 s, entropie 7,2) | réglés sur des simulations | à vérifier dans un vrai cabinet |
| Un seul poste surveillé par l'agent | les autres postes ne sont vus que par le réseau | déployer l'agent sur chaque poste Linux, même base |
| Pas de rôles (lecture / administration) ni de TLS | un seul jeton, accès par tunnel SSH | prévus si le temps le permet |
