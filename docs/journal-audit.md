# Journal d'audit inviolable (`commun/journal.py`)

Question de la soutenance : « si un employé passe une alerte en *traitée* pour cacher quelque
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
(agent) ; `migration_schema`, `purge` (outils). Les lignes antérieures à la version 2 sont
« scellées » à la migration : elles entrent dans la chaîne telles quelles, avec `acteur` vide.

## Limite honnête
Un attaquant root peut retirer `chattr +a`, réécrire les ancres et la base. On le détecte
seulement si les ancres ont été copiées ailleurs (amélioration : les envoyer chaque jour par
courriel au prestataire). C'est une limite affichée dans `/api/couverture`.

## Tests
`tests/test_journal.py` (15 tests) : chaîne intacte, déclencheurs, modification, suppression,
mauvaise clé, faussaire qui recalcule la chaîne avec sa propre clé, troncature, chaîne recalculée
en mode sans clé (détectée par les ancres), deux processus concurrents, migration v1 → v2.
