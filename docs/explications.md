# Textes d'explication des détections (tâche B1)

*Relecture : Hind Zabrati (étudiante B). Les textes vivent dans `commun/catalogue.py`, que seule
l'étudiante A modifie : ce document propose les nouvelles versions, A les reporte dans le code.*

## Pour qui on écrit
La lectrice type est **la secrétaire ou la médecin du cabinet**, seule devant l'écran, parfois
inquiète, sans informaticien à côté. Elle doit comprendre en une lecture **ce qui s'est passé**
et **ce qu'elle peut faire maintenant**.

## Règles de rédaction appliquées
1. **Jamais de certitude non prouvée.** « Cela peut indiquer », « ressemble à », jamais « vous
   êtes attaqué ». Une alerte est un signal à vérifier (principe du catalogue).
2. **Tout mot technique est expliqué entre parenthèses** la première fois : SSH, port, SMB,
   sudo, cron… ou remplacé par un mot courant.
3. **L'action commence par un verbe** et se fait sans compétence informatique, ou dit
   clairement « demandez à votre prestataire ».
4. **Une seule consigne d'urgence, toujours la même** : « débranchez le câble réseau ou coupez
   le Wi-Fi de l'appareil, **sans l'éteindre** » (éteindre efface des traces utiles à l'analyse
   et peut aggraver un chiffrement en cours).
5. **Toujours une explication bénigne possible** quand elle existe (maintenance, sauvegarde,
   inventaire) : cela évite la panique et les fausses alertes « tout le cabinet arrête ».
6. **Vouvoiement, phrases courtes, pas plus de trois phrases** par texte.

## Bilan
| | Nombre |
|---|---|
| Détections relues | 35 (16 réseau, 19 poste) |
| Textes validés sans changement | 17 |
| Textes réécrits | 18 |
| Erreurs corrigées | 2 (accord grammatical sur 9000015, action vague sur 1000002) |

## Textes réécrits
Format : **E** = explication (« ce qui s'est passé »), **A** = action (« ce que vous pouvez
faire »). Seuls les champs modifiés sont donnés.

### 1000002 Tentatives SSH répétées
- **E** : Un appareil a essayé de très nombreuses fois de se connecter en SSH (outil
  d'administration à distance) en peu de temps. Cela ressemble à quelqu'un qui essaie de deviner
  un mot de passe.
- **A** : Notez l'adresse de l'appareil source. Si elle n'appartient pas au cabinet ou à votre
  prestataire, demandez-lui de la bloquer et de vérifier les mots de passe.
- *Pourquoi* : « Vérifiez si cet appareil est légitime » ne dit pas comment faire.

### 1000003 Connexion sortante vers un port de contrôle à distance
- **E** : Un appareil du cabinet a essayé de joindre un serveur sur Internet par une « porte »
  (port réseau) souvent utilisée par les logiciels de prise de contrôle à distance. Cela peut
  indiquer un poste piraté, mais ce n'est pas une preuve.
- **A** : Identifiez l'appareil et demandez à son utilisateur ce qu'il faisait. En cas de doute,
  débranchez le câble réseau ou coupez le Wi-Fi, sans l'éteindre, et prévenez votre prestataire.

### 1000010 Partage de fichiers Windows (SMB) contacté depuis Internet
- **E** : Un appareil situé hors du cabinet a essayé d'accéder au partage de fichiers Windows
  (SMB, port 445) d'un appareil du cabinet. Ce service ne devrait jamais être joignable depuis
  Internet : c'est par lui que le rançongiciel WannaCry s'est propagé en 2017.
- *Pourquoi* : « contacté » remplacé par « essayé d'accéder » (on ne sait pas si cela a réussi),
  date de WannaCry ajoutée pour l'oral.

### 1000012 Ancien protocole de partage SMBv1 encore actif
- **E** : Un appareil accepte encore SMBv1, une très ancienne version du partage de fichiers
  Windows, connue pour ses failles et utilisée par les rançongiciels WannaCry et NotPetya pour
  se propager.
- **A** : Demandez à votre prestataire de désactiver SMBv1 sur cet appareil. Si c'est un appareil
  d'imagerie qui ne peut pas être mis à jour, faites-le placer sur un réseau séparé.

### 1000015 Bureau à distance entre deux appareils du cabinet
- **A** : Vérifiez qu'une maintenance était prévue à ce moment-là. Si personne n'intervenait,
  prévenez votre prestataire : un attaquant passe souvent ainsi d'un poste à l'autre.
- *Pourquoi* : la version d'origine ne disait pas quoi faire si la réponse est « non ».

### 1000016 Connexion SSH depuis Internet
- **E** : Un appareil situé hors du cabinet a essayé d'ouvrir une session SSH (outil
  d'administration à distance) sur un appareil du cabinet.
- **A** : Demandez à votre prestataire si un accès à distance est prévu. Sinon, faites fermer le
  port 22 sur la box ou le pare-feu.

### 1000021 Volume important de données envoyé vers l'extérieur
- **A** : Vérifiez si une sauvegarde en ligne, une mise à jour ou un envoi volumineux (examens,
  imagerie) était prévu à cette heure-là. Sinon, prévenez votre prestataire et le responsable du
  traitement des données (en général le médecin titulaire).
- *Pourquoi* : « responsable du traitement » est le terme de la loi 09-08 ; on précise qui c'est.

### 1000022 Balayage de ports sur le réseau du cabinet
- **E** : Un appareil a frappé à un très grand nombre de « portes » (ports réseau) des appareils
  du cabinet en quelques secondes. C'est ainsi qu'on repère les services ouverts avant une
  attaque ; c'est aussi ce que fait un outil d'inventaire de votre prestataire.
- **A** : Demandez à votre prestataire s'il faisait un inventaire. Sinon, identifiez l'appareil
  source et prévenez-le.

### 9000003 Fichier appât ouvert
- **E** : Un fichier appât a été ouvert. C'est un faux fichier, placé exprès parmi les dossiers
  patients, que personne n'a de raison de consulter : quelqu'un, ou un programme, parcourt
  peut-être les dossiers.
- *Pourquoi* : la notion d'appât n'était pas expliquée (alors qu'elle l'est pour 9000001).

### 9000005 Fichier patient devenu illisible (chiffré)
- **E** : Le contenu d'un fichier patient est devenu du « bruit » aléatoire, ce qui est la
  signature d'un fichier chiffré par un rançongiciel. Cela peut aussi arriver quand un logiciel
  compresse ou protège lui-même le fichier.

### 9000006 Fichier de rançon ou extension de rançongiciel
- **A** : Ne payez rien et ne répondez pas aux auteurs. Prenez une photo du message de rançon
  (avec votre téléphone), débranchez l'appareil du réseau sans l'éteindre et appelez votre
  prestataire.
- *Pourquoi* : la photo du message identifie souvent la famille de rançongiciel (utile pour
  savoir s'il existe un outil de déchiffrement gratuit).

### 9000007 Fichier système sensible modifié
- **E** : Un fichier qui contrôle les comptes, les droits d'administrateur ou les programmes
  lancés au démarrage a été modifié. C'est normal pendant une mise à jour ou une intervention ;
  c'est aussi une façon pour un attaquant de s'installer durablement.
- **A** : Demandez à votre prestataire si une mise à jour ou une intervention a eu lieu à ce
  moment-là. Sinon, demandez-lui de vérifier l'appareil.

### 9000009 Suppression massive de fichiers patients
- **E** : Un grand nombre de fichiers des dossiers patients ont été supprimés en moins d'une
  minute. Cela peut être un rangement volontaire, mais aussi un rançongiciel ou un acte de
  malveillance.
- **A** : Si personne n'a fait de rangement, débranchez l'appareil du réseau sans l'éteindre et
  appelez votre prestataire. Ne restaurez rien vous-même : vérifiez d'abord avec lui que la
  sauvegarde est saine.
- *Pourquoi* : pas d'explication bénigne ; restaurer trop tôt peut réinfecter ou écraser des
  traces.

### 9000012 Mot de passe administrateur (sudo) refusé
- **E** : Quelqu'un a essayé d'obtenir les droits d'administrateur de l'appareil (commande sudo)
  avec un mot de passe incorrect. Une faute de frappe est l'explication la plus fréquente.
- **A** : Demandez qui utilisait l'appareil à ce moment-là. Si les refus se répètent sans
  explication, prévenez votre prestataire.

### 9000013 Compte non autorisé à devenir administrateur
- **E** : Un compte qui n'a pas le droit d'administrer l'appareil a essayé de le faire (commande
  sudo). Un utilisateur ordinaire n'a normalement aucune raison de le tenter.
- **A** : Demandez à la personne qui utilise ce compte ce qu'elle voulait faire. Si personne ne
  le sait, prévenez votre prestataire.

### 9000015 Connexion SSH réussie
- **E** : Quelqu'un s'est connecté à cet appareil par SSH (administration à distance). La
  connexion est enregistrée pour la traçabilité.
- *Pourquoi* : correction grammaticale (« Elle est gardée » renvoyait à « quelqu'un »).

### 9000017 Service de sécurité arrêté
- **E** : Un service de protection (Suricata, auditd ou CabinetShield lui-même) a été arrêté. Les
  rançongiciels désactivent souvent les protections juste avant de chiffrer les fichiers.
- **A** : Demandez à votre prestataire si une maintenance était en cours. Sinon, prévenez-le
  immédiatement : l'appareil n'est peut-être plus surveillé.

### 9000019 Fichier patient modifié hors des heures d'ouverture
- **E** : Un fichier patient a été modifié en dehors des heures d'ouverture du cabinet. Un
  travail en soirée l'explique souvent ; sinon, cela mérite une vérification.
- **A** : Vérifiez si quelqu'un travaillait à ce moment-là, sur place ou à distance.

## Textes validés sans changement
1000001, 1000011, 1000013, 1000014, 1000017, 1000018, 1000019, 1000020, 9000001, 9000002,
9000004, 9000008, 9000010, 9000011, 9000014, 9000016, 9000018.

## Points pour l'étudiante A
- Le titre de 1000011 est long (« Un appareil contacte le partage de fichiers de nombreux
  appareils ») : proposition plus courte pour l'interface : « Recherche de partages de fichiers
  sur de nombreux appareils ».
- Uniformiser « déconnectez-le du réseau » et « débranchez l'appareil du réseau » avec la
  formule de la règle 4 ci-dessus.
- Après report dans le code : régénérer `docs/couverture.md` (`scripts/generer-couverture.py`).
