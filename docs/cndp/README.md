# Dossier CNDP de CabinetShield (tâche B4)

*Rédaction : Hind Zabrati (étudiante B). Textes de référence lus pour ce dossier : loi n° 09-08
(Dahir n° 1-09-15 du 18 février 2009, B.O. n° 5714), décret n° 2-09-165 du 21 mai 2009, et
délibération CNDP n° D-941-2025 du 28/11/2025 (modèle d'autorisation pour le suivi des patients).*

> Ce dossier est un travail d'étudiantes, pas un avis juridique. Avant un déploiement réel, le
> cabinet doit faire valider sa démarche par la CNDP ou un juriste.

| Document | Contenu |
|---|---|
| [`fiche-traitement.md`](fiche-traitement.md) | Le traitement « sécurité du système d'information » que CabinetShield met en œuvre, décrit comme dans une demande à la CNDP |
| [`liste-controle.md`](liste-controle.md) | Les obligations de la loi 09-08, et pour chacune ce que fait CabinetShield et ce qui reste au cabinet |
| [`affiche-information.md`](affiche-information.md) | Ce qu'est vraiment « l'affiche CNDP », et les deux modèles d'information à afficher |

## L'essentiel en cinq points
1. **Le cabinet est le responsable du traitement**, pas CabinetShield ni le prestataire.
   Le prestataire qui installe et surveille l'outil est un **sous-traitant** (art. 23).
2. **Ce que CabinetShield traite** : des données sur le personnel (comptes, connexions, commandes
   d'administration), des adresses IP d'appareils, et des **références pseudonymisées** de
   fichiers patients. Il ne lit jamais le contenu médical.
3. **Le régime** : les données de santé imposent une **autorisation préalable** (art. 12-1 et 21).
   CabinetShield n'en traite pas le contenu ; les noms de fichiers patients sont masqués. Notre
   analyse : le traitement de sécurité relève de la **déclaration préalable** (art. 12-2), en
   complément de l'autorisation que le cabinet doit déjà avoir pour ses dossiers patients
   (délibération D-941-2025). *À confirmer auprès de la CNDP* : un nom de fichier masqué reste
   une donnée personnelle pseudonymisée, rattachable à un patient avec la clé.
4. **Les personnes doivent être informées** (art. 5) : le personnel, surtout, puisque ses
   connexions sont enregistrées. C'est le sens de « l'affiche CNDP ».
5. **La sécurité est une obligation légale** (art. 23), sanctionnée pénalement (art. 58 et 61) :
   CabinetShield est précisément une des « mesures techniques appropriées » que la loi exige.
