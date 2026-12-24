# Plans de réponse : les 15 premières minutes (tâche B2)

*Rédaction : Hind Zabrati (étudiante B). Un plan par scénario de `commun/catalogue.py`
(`reconnaissance`, `acces_distant`, `ransomware`, `exfiltration`) : l'interface affiche le plan
du scénario de l'incident ouvert (tâche B8). Garder ces clés de section.*

## Principes communs aux quatre plans
- **Écrit pour le personnel du cabinet**, pas pour un informaticien : chaque étape se fait sans
  compétence technique, en moins de deux minutes.
- **Contenir d'abord, comprendre ensuite.** Dans les 15 premières minutes, le but n'est pas de
  savoir ce qui s'est passé mais d'empêcher que cela s'aggrave et de garder les traces.
- **Débrancher, ne pas éteindre.** Couper le câble réseau ou le Wi-Fi isole l'appareil ;
  l'éteindre efface la mémoire (clés de chiffrement parfois récupérables, traces de l'attaque).
- **Tout noter, avec l'heure.** Une feuille papier suffit : ce que vous avez vu, fait, appelé.
  Elle servira au prestataire, à l'assurance et, si besoin, à la police.
- **Une alerte n'est pas une preuve.** Chaque plan commence par une vérification rapide.

### À remplir par le cabinet avant d'en avoir besoin
| Contact | Nom | Téléphone |
|---|---|---|
| Prestataire informatique (astreinte) | | |
| Responsable du traitement des données (souvent le médecin titulaire) | | |
| Éditeur du logiciel médical / du PACS | | |
| Assureur (si contrat cyber) | | |

Imprimer cette page et la garder près du poste d'accueil : en cas d'attaque, l'ordinateur ne
sera peut-être plus utilisable.

---

## `ransomware` : Rançongiciel

**Quand** : fichier appât touché, fichiers patients modifiés ou supprimés en masse, fichiers
devenus illisibles, message de rançon, service de sécurité arrêté.
C'est le plan **le plus urgent** : un rançongiciel chiffre des centaines de fichiers par minute.

| Minute | Action | Qui |
|---|---|---|
| 0 | **Débrancher le câble réseau ou couper le Wi-Fi de l'appareil indiqué, sans l'éteindre.** S'il y a un doute sur l'appareil, débrancher la box Internet. | La personne devant l'écran |
| 1 | Débrancher aussi les **disques de sauvegarde USB** branchés, pour les protéger. | Idem |
| 2 | Prévenir tout le cabinet : **ne plus ouvrir de fichier**, ne pas brancher de clé USB. | Idem |
| 3 | **Photographier l'écran** (message de rançon, alerte CabinetShield) avec un téléphone. | Idem |
| 5 | **Appeler le prestataire** : nom de l'appareil, heure de l'alerte, ce qui est affiché. | Responsable du cabinet |
| 10 | Prévenir le **responsable du traitement** : des données de santé sont peut-être touchées. | Responsable du cabinet |
| 15 | Passer en **mode dégradé** : agenda et dossiers sur papier, reporter ce qui peut l'être. | Tout le cabinet |

**À ne pas faire**
- Ne **pas payer** la rançon et ne pas contacter les auteurs : rien ne garantit la restitution,
  et cela finance la prochaine attaque.
- Ne **pas éteindre** ni redémarrer l'appareil, ne pas lancer d'antivirus « pour voir ».
- Ne **pas restaurer** une sauvegarde soi-même : elle est peut-être déjà chiffrée, ou la
  restauration réinfecterait le cabinet. C'est au prestataire de vérifier qu'elle est saine.

**Ensuite (prestataire)** : identifier le point d'entrée, nettoyer ou réinstaller, restaurer
depuis une sauvegarde vérifiée, changer les mots de passe. Envisager une plainte (police
judiciaire) et un signalement au CERT national, maCERT (DGSSI).

---

## `exfiltration` : Fuite de données médicales

**Quand** : images médicales (DICOM) ou messages de santé (HL7) envoyés vers l'extérieur, gros
volume sortant, serveur d'images (PACS) joignable depuis Internet, fichier appât ouvert.

| Minute | Action | Qui |
|---|---|---|
| 0 | **Vérifier** : un envoi était-il prévu (radiologue, laboratoire, hébergeur, sauvegarde en ligne) ? Si oui, noter qui l'a confirmé ; l'alerte peut être passée en « traitée ». | La personne devant l'écran |
| 2 | Sinon, **débrancher l'appareil émetteur du réseau, sans l'éteindre**. | Idem |
| 4 | Si l'alerte dit « contacté depuis Internet » (PACS exposé) : demander au prestataire de **fermer les ports 104 et 11112** sur la box ou le pare-feu. | Prestataire, par téléphone |
| 6 | **Noter** : appareil, destination (adresse affichée), heure, volume. | La personne devant l'écran |
| 8 | **Appeler le prestataire.** | Responsable du cabinet |
| 10 | **Prévenir le responsable du traitement** : c'est lui qui répond, au titre de la loi 09-08, de la sécurité des données des patients. | Responsable du cabinet |

**À ne pas faire**
- Ne pas supprimer les fichiers concernés « pour limiter les dégâts » : ce sont des preuves.
- Ne pas prévenir les patients avant d'avoir établi les faits avec le prestataire.

**Ensuite** : établir quelles données sont sorties et vers où. La loi 09-08 n'impose pas de
notification d'une fuite à la CNDP dans un délai donné, mais le responsable du traitement doit
assurer la sécurité des données (art. 23) et la négligence qui facilite une divulgation est
sanctionnée (art. 61). Informer la CNDP et les patients concernés est donc **recommandé**, à
décider avec le responsable du traitement (voir `docs/cndp/`).

---

## `acces_distant` : Prise de contrôle à distance

**Quand** : bureau à distance (RDP) ou SSH contacté depuis Internet, mots de passe essayés en
masse, connexion réussie après des échecs, nouvelle clé SSH, nouveau compte, tâche planifiée
ou fichier système modifié, tentative de devenir administrateur.

| Minute | Action | Qui |
|---|---|---|
| 0 | **Vérifier** : le prestataire intervenait-il à distance à ce moment-là ? Si oui, noter son nom ; l'alerte peut être passée en « traitée ». | La personne devant l'écran |
| 2 | Si une **connexion a réussi** (alerte « Connexion SSH réussie après de nombreux échecs », « Nouvelle clé SSH », « Nouveau compte ») et que personne ne l'explique : **débrancher l'appareil du réseau, sans l'éteindre**. | Idem |
| 4 | Si ce ne sont **que des tentatives** depuis Internet : l'appareil peut rester branché ; noter l'adresse source. | Idem |
| 6 | **Appeler le prestataire** : faire fermer le port concerné (3389 bureau à distance, 22 SSH) ou le placer derrière un VPN. | Responsable du cabinet |
| 10 | **Changer le mot de passe** du compte visé depuis un autre appareil sain, s'il a pu être deviné. | Prestataire ou utilisateur du compte |

**À ne pas faire**
- Ne pas supprimer soi-même le compte ou la clé suspects : le prestataire doit d'abord voir ce
  qu'ils ont permis de faire.
- Ne pas réutiliser l'ancien mot de passe, ni un mot de passe utilisé ailleurs.

**Ensuite** : vérifier les comptes, les clés SSH et les tâches planifiées de l'appareil ;
généraliser des mots de passe longs ; n'ouvrir aucun accès à distance sans VPN.

---

## `reconnaissance` : Repérage du réseau

**Quand** : balayage de ports, pings nombreux. C'est le plan **le moins urgent** : un repérage
précède souvent une attaque, mais c'est aussi le travail normal d'un outil d'inventaire.

| Minute | Action | Qui |
|---|---|---|
| 0 | **Vérifier** : le prestataire faisait-il un inventaire ou une maintenance ? Si oui, passer l'alerte en « traitée ». | La personne devant l'écran |
| 3 | Sinon, **identifier l'appareil source** (son adresse est affichée) : est-ce un appareil du cabinet ? | Idem |
| 5 | Appareil **inconnu** (adresse jamais vue, appareil d'un visiteur) : le débrancher ou couper le Wi-Fi invités. | Idem |
| 8 | **Prévenir le prestataire** dans la journée, et surveiller l'interface : un autre incident sur le même appareil serait un mauvais signe. | Responsable du cabinet |

**À ne pas faire** : ne pas ignorer un repérage répété venant d'un poste du cabinet : il peut
être déjà infecté et chercher où se propager.

**Ensuite** : séparer le Wi-Fi des visiteurs du réseau du cabinet, tenir à jour la liste des
appareils (la page « Appareils » montre ceux qui ont une alerte ouverte).

---

## Pour l'interface (tâche B8)
Pour chaque scénario : un titre, le tableau « minute / action / qui », la liste « à ne pas
faire », le paragraphe « ensuite ». Afficher en tête les deux premières actions en gros
caractères, et le bouton « imprimer le plan ». Les textes sont copiés dans
`web/plans-reponse.json` par `python3 scripts/generer-plans.py` : corriger un plan se fait ici,
puis on relance le script (un test vérifie que les deux fichiers correspondent).
