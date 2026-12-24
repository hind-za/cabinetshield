# Fiche de traitement : sécurité du système d'information du cabinet

*Présentée comme les rubriques d'une demande à la CNDP (formulaires ou plateforme CNDP-FORMS).
Les champs entre crochets sont à remplir par le cabinet.*

## 1. Responsable du traitement
| | |
|---|---|
| Nom | [Cabinet du Dr …] |
| Adresse | [Adresse du cabinet] |
| Représentant | [Médecin titulaire] |
| Contact pour les droits d'accès, de rectification et d'opposition | [adresse e-mail ou postale du cabinet] |
| Sous-traitant | [Prestataire informatique] : installation, maintenance et surveillance de CabinetShield ; contrat avec clauses de sécurité et de confidentialité (art. 23-2) |

## 2. Dénomination et finalité
**Dénomination** : « Détection des incidents de sécurité du système d'information ».

**Finalité unique** : détecter les attaques informatiques visant le cabinet (rançongiciel,
intrusion, fuite de données) pour protéger les données des patients, conformément à
l'obligation de sécurité de l'article 23 de la loi 09-08.

**Finalités exclues** (aucun usage ultérieur incompatible, art. 3-1-b) : surveillance de la
productivité du personnel, contrôle des horaires, sanction disciplinaire fondée sur l'activité
normale, analyse du contenu médical.

**Base légale** : le consentement n'est pas exigé lorsque le traitement est nécessaire au
respect d'une obligation légale du responsable (art. 4-a) ; ici, l'obligation de sécurité de
l'article 23. Le personnel est néanmoins informé (art. 5, voir `affiche-information.md`).

## 3. Personnes concernées et données traitées
| Personnes | Données | Source | Pourquoi c'est nécessaire |
|---|---|---|---|
| Personnel du cabinet | Nom de compte, date et heure de connexion, adresse IP d'origine, commandes d'administration (sudo), création de comptes | Journaux du système (journald, auditd) | Détecter un mot de passe volé ou un compte créé par un attaquant |
| Personnel et prestataire | Programme et compte à l'origine d'une modification de fichier | auditd | Distinguer une intervention normale d'un logiciel malveillant |
| Patients (indirectement) | **Référence pseudonymisée** du fichier modifié : `dossiers/[d-1a2b3c4d]/[f-9f8e7d6c].pdf` | Agent sur le poste | Dire *quels* dossiers un rançongiciel a touchés, sans écrire de nom de patient |
| Appareils du cabinet et correspondants externes | Adresses IP, ports, volumes échangés | Copie du trafic réseau (Suricata) | Repérer une fuite d'images ou une connexion depuis Internet |

**Données NON traitées** : contenu des dossiers médicaux, contenu des messages, mots de passe,
navigation web détaillée. Les fichiers patients sont lus uniquement pour en calculer
l'empreinte et l'entropie (chiffrement ou non), jamais stockés ni transmis.

**Minimisation (art. 3-1-c)** : une alerte répétée est enregistrée une fois avec un compteur ;
les connexions réussies ordinaires sont des alertes « informatives », sans action demandée.

## 4. Durée de conservation (art. 3-1-e)
| Données | Durée | Justification |
|---|---|---|
| Alertes et incidents **traités** | **180 jours**, puis suppression automatique (`cabinetshield-retention.timer`, chaque nuit) | Une intrusion est souvent découverte des semaines après son début : six mois permettent de remonter à son origine et de comparer avec un nouvel incident. Au-delà, l'intérêt pour la sécurité ne justifie plus de garder les connexions du personnel. |
| Alertes **non traitées** | Jusqu'à leur traitement | Les supprimer ferait disparaître une attaque non examinée ; l'outil les compte et le signale. |
| Journal d'audit | **3 ans** (`CS_JOURNAL_JOURS`, à valider par le cabinet), puis suppression automatique | Il prouve qui a traité quelle alerte, au-delà de la vie des alertes. Il ne contient pas de données de patients, mais des données du personnel (comptes, adresses IP) : il lui faut donc une durée définie. |

## 5. Destinataires
- Le personnel habilité du cabinet (interface, par tunnel SSH, avec un jeton).
- Le prestataire, sous-traitant, pour la maintenance et l'analyse d'un incident.
- Facultatif : le SIEM du prestataire (`docs/siem.md`), qui reçoit des références
  pseudonymisées, jamais de nom de patient. **Si ce SIEM est hébergé hors du Maroc, c'est un
  transfert à l'étranger soumis à autorisation préalable** (art. 12, 43 et 44).
- Les autorités (police judiciaire, maCERT) en cas de plainte, sur décision du cabinet.

## 6. Mesures de sécurité (art. 23)
| Risque | Mesure dans CabinetShield |
|---|---|
| Accès non autorisé à l'interface | API sur 127.0.0.1 seulement, accès par tunnel SSH, jeton aléatoire comparé en temps constant, refus journalisés |
| Lecture de la base | Fichiers en mode 0750, compte de service dédié sans connexion possible |
| Divulgation de noms de patients | Noms de fichiers masqués par HMAC-SHA-256 dans les alertes et à l'export |
| Falsification des traces | Journal d'audit chaîné par HMAC, ancres en ajout seul (`chattr +a`) |
| Détournement de l'outil lui-même | Services durcis (systemd), agent sans réseau, export SIEM limité à une seule adresse |
| Conservation excessive | Purge automatique, journalisée |

## 7. Transferts à l'étranger
Aucun par défaut : tout reste sur l'appareil du cabinet. Voir la rubrique 5 pour le SIEM.
