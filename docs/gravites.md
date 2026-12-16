# Gravités CabinetShield

Une alerte est un **signal à vérifier**, jamais la preuve d'une compromission.

| Gravité CabinetShield | Signification | Couleur UI |
|---|---|---|
| informatif | Événement normal ou sans risque, à titre d'information | gris |
| faible | Comportement inhabituel, à surveiller | jaune |
| moyen | Comportement suspect, à vérifier dans la journée | orange |
| eleve | Comportement très suspect, à vérifier rapidement | rouge |

## Règles d'attribution (ordre de priorité)
1. Dictionnaire d'explications : une entrée par `signature_id` impose la gravité.
2. Sinon, selon la catégorie (`classtype`) : `not-suspicious` → informatif.
3. Sinon, selon la gravité Suricata : 3 → faible, 2 → moyen, 1 → eleve
   (attention : chez Suricata, 1 est la gravité la plus forte).
4. Sinon : moyen, avec une confiance « faible ».

## Confiance
- elevee : signature_id présent dans le dictionnaire.
- moyenne : catégorie connue seulement.
- faible : ni l'un ni l'autre (explication générique).

## Gravité de chaque détection
Depuis la semaine 5, la gravité, la confiance et l'explication de chaque règle (réseau
1000001-1000049, endpoint 9000001-9000099) sont dans **`commun/catalogue.py`**, source unique
utilisée par le collecteur, l'agent et l'API. Le tableau complet est dans `docs/couverture.md`
(généré). Le dictionnaire du point 1 ci-dessus est désormais ce catalogue.

## Gravité d'un incident
Calculée à partir de son score (0-100) : ≥ 70 élevé, ≥ 40 moyen, ≥ 15 faible, sinon
informatif. Voir `docs/correlation.md`.

## Déduplication
Clé réseau : `signature_id|src_ip|dest_ip|dest_port` (le port source change à chaque
connexion, il n'est pas dans la clé). Clé endpoint : `signature_id|appareil|objet`. Une répétition incrémente `compteur` et met
à jour `derniere_vue`.
Une alerte « traitee » qui revient repasse à « a_examiner » (`alerte_reouverte` dans le
journal) et ouvre un nouvel incident.
