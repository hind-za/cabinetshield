# Couverture ATT&CK de CabinetShield

*Généré depuis `commun/catalogue.py` par `scripts/generer-couverture.py` : ne pas modifier à la main.*

Identifiants de la matrice ATT&CK Enterprise, **vérifiés un par un sur attack.mitre.org le 16/12/2026 (ATT&CK v20.1)**. La v20 a réorganisé la défense : « Désactivation d'outils de sécurité » est passée de T1562.001 à **T1685**, sous la nouvelle tactique **TA0112** (Defense Impairment) ; TA0005 s'appelle désormais « Stealth ».

**35 détections** (16 réseau, 19 endpoint), **20 techniques**, 4 scénarios.

## Repérage du réseau (`reconnaissance`)

Un appareil explore le réseau du cabinet à la recherche d'appareils ou de services ouverts. Souvent le prélude d'une attaque, parfois un outil d'inventaire légitime.

| Étape | Technique | Détection | Source | Gravité |
|---|---|---|---|---|
| Découverte du réseau (TA0007) | T1018 Découverte d'appareils distants | 1000001 Test de présence (ping) | reseau | informatif |
| Découverte du réseau (TA0007) | T1046 Découverte de services réseau | 1000022 Balayage de ports sur le réseau du cabinet | reseau | moyen |

## Prise de contrôle à distance (`acces_distant`)

Quelqu'un tente d'entrer sur un appareil du cabinet depuis l'extérieur (bureau à distance, SSH), de deviner un mot de passe, puis de s'installer durablement ou d'obtenir les droits d'administrateur.

| Étape | Technique | Détection | Source | Gravité |
|---|---|---|---|---|
| Accès initial (TA0001) | T1133 Services distants exposés | 1000013 Bureau à distance (RDP) contacté depuis Internet | reseau | eleve |
| Accès initial (TA0001) | T1133 Services distants exposés | 1000016 Connexion SSH depuis Internet | reseau | moyen |
| Accès initial (TA0001) | T1078 Comptes valides | 9000015 Connexion SSH réussie | endpoint | informatif |
| Vol d'identifiants (TA0006) | T1110 Force brute (mots de passe) | 1000002 Tentatives SSH répétées | reseau | moyen |
| Vol d'identifiants (TA0006) | T1110 Force brute (mots de passe) | 1000014 Tentatives répétées de bureau à distance (RDP) | reseau | eleve |
| Vol d'identifiants (TA0006) | T1110 Force brute (mots de passe) | 9000010 Échecs répétés de connexion SSH | endpoint | moyen |
| Vol d'identifiants (TA0006) | T1078 Comptes valides | 9000011 Connexion SSH réussie après de nombreux échecs | endpoint | eleve |
| Persistance (TA0003) | T1543.002 Service système créé ou modifié (systemd) | 9000007 Fichier système sensible modifié | endpoint | moyen |
| Persistance (TA0003) | T1098.004 Manipulation de compte : clés SSH autorisées | 9000008 Nouvelle clé SSH autorisée | endpoint | eleve |
| Persistance (TA0003) | T1136.001 Création de compte local | 9000016 Nouveau compte utilisateur créé | endpoint | moyen |
| Persistance (TA0003) | T1053.003 Tâche planifiée : cron | 9000018 Tâche planifiée créée ou modifiée | endpoint | moyen |
| Élévation de privilèges (TA0004) | T1548.003 Abus de sudo | 9000012 Mot de passe administrateur (sudo) refusé | endpoint | moyen |
| Élévation de privilèges (TA0004) | T1548.003 Abus de sudo | 9000013 Compte non autorisé à devenir administrateur | endpoint | eleve |
| Élévation de privilèges (TA0004) | T1548.003 Abus de sudo | 9000014 Commande exécutée en administrateur | endpoint | informatif |
| Contrôle à distance (TA0011) | T1571 Port non standard | 1000003 Connexion sortante vers un port de contrôle à distance | reseau | eleve |

## Rançongiciel (`ransomware`)

Un logiciel malveillant se propage sur le réseau (souvent par le partage de fichiers Windows, SMB), désactive les protections puis chiffre les fichiers pour exiger une rançon.

| Étape | Technique | Détection | Source | Gravité |
|---|---|---|---|---|
| Accès initial (TA0001) | T1190 Exploitation d'une application exposée | 1000010 Partage de fichiers Windows (SMB) contacté depuis Internet | reseau | eleve |
| Découverte du réseau (TA0007) | T1046 Découverte de services réseau | 1000011 Un appareil contacte le partage de fichiers de nombreux appareils | reseau | eleve |
| Propagation à d'autres appareils (TA0008) | T1210 Exploitation de services distants | 1000012 Ancien protocole de partage SMBv1 encore actif | reseau | moyen |
| Propagation à d'autres appareils (TA0008) | T1021.001 Services distants : bureau à distance (RDP) | 1000015 Bureau à distance entre deux appareils du cabinet | reseau | faible |
| Neutralisation des défenses (TA0112) | T1685 Désactivation ou modification des outils de sécurité | 9000017 Service de sécurité arrêté | endpoint | eleve |
| Impact (chiffrement, destruction) (TA0040) | T1486 Chiffrement de données (rançongiciel) | 9000001 Fichier appât modifié | endpoint | eleve |
| Impact (chiffrement, destruction) (TA0040) | T1486 Chiffrement de données (rançongiciel) | 9000002 Fichier appât supprimé ou renommé | endpoint | eleve |
| Impact (chiffrement, destruction) (TA0040) | T1486 Chiffrement de données (rançongiciel) | 9000004 Modification massive de fichiers patients | endpoint | eleve |
| Impact (chiffrement, destruction) (TA0040) | T1486 Chiffrement de données (rançongiciel) | 9000005 Fichier patient devenu illisible (chiffré) | endpoint | eleve |
| Impact (chiffrement, destruction) (TA0040) | T1486 Chiffrement de données (rançongiciel) | 9000006 Fichier de rançon ou extension de rançongiciel | endpoint | eleve |
| Impact (chiffrement, destruction) (TA0040) | T1485 Destruction de données | 9000009 Suppression massive de fichiers patients | endpoint | eleve |
| Impact (chiffrement, destruction) (TA0040) | T1565.001 Modification de données stockées | 9000019 Fichier patient modifié hors des heures d'ouverture | endpoint | faible |

## Fuite de données médicales (`exfiltration`)

Des données de patients (images DICOM, messages HL7, fichiers) quittent le cabinet vers l'extérieur, ou un serveur d'images est exposé sur Internet.

| Étape | Technique | Détection | Source | Gravité |
|---|---|---|---|---|
| Accès initial (TA0001) | T1190 Exploitation d'une application exposée | 1000019 Serveur d'images médicales (PACS) contacté depuis Internet | reseau | eleve |
| Collecte de données (TA0009) | T1005 Données du système local | 9000003 Fichier appât ouvert | endpoint | moyen |
| Sortie de données (TA0010) | T1048 Exfiltration par un protocole autre que le canal de contrôle | 1000017 Images médicales (DICOM) envoyées vers l'extérieur | reseau | eleve |
| Sortie de données (TA0010) | T1048 Exfiltration par un protocole autre que le canal de contrôle | 1000018 Échange DICOM vers l'extérieur sur un port inhabituel | reseau | eleve |
| Sortie de données (TA0010) | T1048 Exfiltration par un protocole autre que le canal de contrôle | 1000020 Messages de santé (HL7) envoyés vers l'extérieur | reseau | eleve |
| Sortie de données (TA0010) | T1048 Exfiltration par un protocole autre que le canal de contrôle | 1000021 Volume important de données envoyé vers l'extérieur | reseau | moyen |

## Ce que CabinetShield ne détecte pas

| Sujet | Pourquoi |
|---|---|
| Trafic chiffré (HTTPS, VPN) | Suricata voit les adresses et les volumes, pas le contenu. Une fuite par un site web chiffré n'est repérée que par son volume (règle 1000021). |
| Hameçonnage (faux e-mails) | Les e-mails ne passent pas par le capteur. Seules les conséquences (connexion de contrôle, chiffrement) peuvent être repérées. |
| Abus par une personne autorisée | Un membre du personnel qui consulte des dossiers avec son propre compte ne produit aucun signal anormal ; il faut les journaux du logiciel médical. |
| Appareils sans agent | La surveillance des fichiers ne couvre que l'appareil où l'agent est installé. Les autres postes ne sont vus que par le réseau. |
| Trafic hors du port miroir | Le Wi-Fi invité, les connexions 4G et les échanges entre deux appareils d'un même commutateur non miroité échappent au capteur réseau. |
| Logiciel médical hébergé (cloud) | Un dossier patient hébergé chez un éditeur est protégé par l'éditeur ; CabinetShield ne voit que la connexion du cabinet vers lui. |
| Attaquant ayant les droits administrateur | Un attaquant root peut arrêter l'agent (alerte 9000017) ou modifier la base ; le journal d'audit chaîné rend toutefois la falsification visible. |
