# Liste de contrôle loi 09-08

Pour chaque obligation : ce que **CabinetShield** apporte, et ce qui reste à faire par **le
cabinet** (aucun logiciel ne remplace une démarche du responsable du traitement).

| # | Obligation (loi 09-08) | CabinetShield | Le cabinet doit | État |
|---|---|---|---|---|
| 1 | Finalité déterminée, pas d'usage incompatible (art. 3-1-b) | Une seule finalité : la sécurité ; aucune fonction de suivi d'activité | L'écrire dans la charte informatique ; ne pas utiliser les alertes pour contrôler les horaires | ☐ |
| 2 | Données adéquates et non excessives (art. 3-1-c) | Pas de contenu médical, noms de patients masqués, alertes dédupliquées | — | ✅ |
| 3 | Durée de conservation limitée (art. 3-1-e, sanction art. 55) | Purge automatique à 180 jours, réglable (`CS_CONSERVATION_JOURS`) | Valider la durée et l'indiquer dans la déclaration | ☐ |
| 4 | Déclaration ou autorisation préalable (art. 12, sanction art. 52) | Fiche de traitement prête (`fiche-traitement.md`) | Déposer la déclaration du traitement de sécurité ; vérifier l'autorisation du traitement « suivi des patients » (D-941-2025) | ☐ |
| 5 | Information des personnes (art. 5) | Modèles prêts (`affiche-information.md`) | Afficher l'avis pour le personnel ; compléter l'information des patients | ☐ |
| 6 | Droits d'accès, de rectification, d'opposition (art. 7 à 9, sanction art. 53) | Les alertes sont dans une base locale interrogeable ; **pas encore de filtre par compte ou par adresse** dans l'API ou l'interface (point ouvert n° 4) | Désigner qui répond aux demandes et dans quel délai | ☐ |
| 7 | Sécurité et confidentialité (art. 23, sanctions art. 58 et 61) | Mesures listées dans la fiche, rubrique 6 | Faire signer au prestataire un contrat avec clauses de sécurité (art. 23-2) ; protéger le jeton et la clé | ☐ |
| 8 | Transfert à l'étranger (art. 43, 44, sanction art. 60) | Aucun transfert par défaut | Si le SIEM du prestataire est à l'étranger : autorisation préalable | ☐ |
| 9 | Données sensibles (santé) traitées seulement si autorisées (art. 21, sanction art. 57) | Contenu médical jamais lu ni stocké | — | ✅ |

## Points ouverts, signalés à l'étudiante A
1. **Chemins de fichiers en clair dans la base.** Les alertes masquent les noms de patients, mais
   la table de référence de l'agent (`fim_reference`, colonne `chemin`) garde le chemin réel de
   chaque fichier, ce qui est nécessaire pour comparer les versions. La base n'est lisible que
   par le compte de service (0750), mais une copie de la base contiendrait les noms des
   patients. Piste : stocker dans cette table le chemin masqué (HMAC) plutôt que le chemin réel.
2. **Le journal d'audit n'est jamais purgé.** C'est voulu pour la preuve, mais l'article 3-1-e
   demande une durée définie. Proposition : archiver puis supprimer au-delà de 3 ans, en gardant
   la dernière ancre pour que la vérification reste possible.
3. **Pas de notification obligatoire des fuites.** La loi 09-08 ne prévoit pas de délai de
   notification d'une violation à la CNDP. Les plans de réponse (`docs/plans-reponse.md`)
   recommandent quand même d'en informer la CNDP et les patients concernés, sur décision du
   responsable du traitement.

4. **Retrouver les données d'une personne.** Pour répondre à une demande d'accès (art. 7), il
   faut extraire les alertes d'un compte ou d'une adresse IP : un filtre `objet` ou `src_ip`
   dans `GET /api/alerts` le permettrait (modification du contrat, côté A).

## Sanctions encourues (rappel pour le rapport)
| Manquement | Article | Peine |
|---|---|---|
| Traitement sans déclaration ou autorisation | 52 | amende de 10 000 à 100 000 DH |
| Refus des droits d'accès, rectification, opposition | 53 | amende de 20 000 à 200 000 DH par infraction |
| Conservation au-delà de la durée prévue | 55 | 3 mois à 1 an d'emprisonnement et/ou 20 000 à 200 000 DH |
| Données de santé sans consentement exprès | 57 | 6 mois à 2 ans et/ou 50 000 à 300 000 DH |
| Absence de mesures de sécurité (art. 23 et 24) | 58 | 3 mois à 1 an et/ou 20 000 à 200 000 DH |
| Transfert illégal à l'étranger | 60 | 3 mois à 1 an et/ou 20 000 à 200 000 DH |
| Usage abusif ou divulgation, **même par négligence** | 61 | 6 mois à 1 an et/ou 20 000 à 300 000 DH |

L'article 61 est l'argument le plus fort pour CabinetShield : un cabinet qui laisse fuiter des
données par négligence (port DICOM ouvert sur Internet, par exemple) s'expose à une sanction
pénale. Détecter et corriger ces expositions, c'est réduire ce risque.
