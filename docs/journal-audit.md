# Journal d'audit inviolable (`commun/journal.py`)

La question à laquelle il répond : « si un employé passe une alerte en *traitée* pour cacher quelque
chose, puis efface la ligne du journal, comment le voyez-vous ? »

## Trois protections, chacune contre un attaquant différent
| Protection | Ce qu'elle empêche | Qui elle arrête |
|---|---|---|
| Déclencheurs SQLite (`admin_log_ajout_seul_maj`, `_sup`) | `UPDATE` et `DELETE` sur le journal | une erreur, un outil SQL, un employé curieux |
| Chaîne HMAC-SHA-256 | modifier, supprimer ou insérer une ligne sans que la vérification échoue | quelqu'un qui accède au fichier `.db` mais pas à la clé |
| Ancres dans un fichier en ajout seul (`chattr +a`) | tronquer la fin du journal, ou tout recalculer | quelqu'un qui a aussi la clé, mais pas root |

## Fonctionnement
Chaque ligne contient `empreinte_prec` (l'empreinte de la ligne précédente, `GENESE-CABINETSHIELD`
pour la première) et

    empreinte = HMAC-SHA-256(clé, JSON[empreinte_prec, horodatage, acteur, action, alerte_id, detail])

Modifier une ligne change son empreinte, ce qui casse le lien avec la suivante. Sans la clé
(`/etc/cabinetshield/cle-journal`, 32 octets, lisible par le seul service), impossible de recalculer.

**Écriture atomique.** Lire la dernière empreinte puis insérer, en deux requêtes, laisserait deux
processus (collecteur, API, agent) écrire deux lignes avec le même prédécesseur. On fait les deux
dans une seule requête `INSERT … SELECT` avec une fonction SQL `cs_empreinte` : SQLite la rend
atomique. Test : `test_deux_processus_ecrivent_sans_casser_la_chaine`.

**Ancres.** Toutes les heures (`cabinetshield-ancre.timer`), on ajoute `horodatage id empreinte`
au fichier `/var/lib/cabinetshield/ancres.log`, protégé par `chattr +a` : même son propriétaire
ne peut qu'y ajouter. La vérification contrôle que chaque ancre existe toujours dans la base :
si quelqu'un tronque le journal ou le recalcule entièrement, les ancres ne correspondent plus.

**Mode sans clé.** Sur un poste de développement sans clé, la chaîne est calculée avec une clé
publique (mode `sans_cle`) : elle détecte les erreurs mais pas un faussaire. L'API l'indique.

## Vérifier
    cabinetshield-outils verifier-journal        # code de sortie 2 si le journal est altéré
    curl -H "Authorization: Bearer $JETON" http://127.0.0.1:5000/api/journal/verification

Réponse en cas d'altération : `{"integre": false, "rupture": 2, "raison": "ligne 2 : contenu
modifié (l'empreinte ne correspond plus)", ...}`.

## Ce qui est journalisé
`changement_statut`, `changement_statut_incident`, `connexion_refusee` (API) ; `incident_cree`,
`alerte_reouverte` (collecteur) ; `agent_demarre`, `agent_arrete`, `reference_integrite_creee`
(agent) ; `reference_integrite_convertie` (agent) ; `migration_schema`, `purge`, `purge_journal`
(outils). Les lignes antérieures à la version 2 sont
« scellées » à la migration : elles entrent dans la chaîne telles quelles, avec `acteur` vide.

## Durée de conservation
Le journal ne contient aucune donnée de patient, mais des données du personnel (comptes,
adresses IP). La loi 09-08 (art. 3) impose une durée limitée : **3 ans par défaut**
(`CS_JOURNAL_JOURS=1095`), plus longue que celle des alertes (180 jours) pour garder la preuve
des actions. Le minuteur quotidien `cabinetshield-retention` applique les deux durées.

Supprimer le début d'une chaîne la casserait. La purge procède donc ainsi :
1. elle **refuse** de purger un journal non intègre (on ne détruit pas une preuve) ;
2. elle supprime les lignes antérieures à la limite et garde l'empreinte de la dernière
   supprimée comme **point de reprise** (`etat_interne`) ;
3. elle écrit une ligne `purge_journal` chaînée qui cite ce point (`reprise #id empreinte`).

La vérification part alors du point de reprise au lieu de `GENESE`. Un point de reprise posé à la
main, sans ligne `purge_journal` qui le confirme, est signalé (« début du journal supprimé sans
purge enregistrée ») ; effacer le point de reprise casse la chaîne. Les ancres des lignes purgées
sont ignorées, sauf celle du point de reprise, qui doit toujours correspondre.

    sudo cabinetshield-outils purger --journal-jours 1095 --simulation

## Limite honnête
Un attaquant root peut retirer `chattr +a`, réécrire les ancres et la base. On le détecte
seulement si les ancres ont été copiées ailleurs (amélioration : les envoyer chaque jour par
courriel au prestataire). C'est une limite affichée dans `/api/couverture`.

## Tests
`tests/test_journal.py` : chaîne intacte, déclencheurs, modification, suppression,
mauvaise clé, faussaire qui recalcule la chaîne avec sa propre clé, troncature, chaîne recalculée
en mode sans clé (détectée par les ancres), deux processus concurrents, migration v1 → v2,
purge avec point de reprise (faux point de reprise, point effacé, journal falsifié refusé).
