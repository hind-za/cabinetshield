# Contrat des semaines 5 et 6 (lot A ↔ lot B)

Rédigé par l'étudiant A, **à relire et valider par l'étudiant B** avant de coder l'interface.
Tout ce qui est décrit ici est implémenté et testé (branche `a/lot-a`). Une demande de
changement passe par une modification de ce fichier, pas par une modification du code de l'autre.

## 1. Ce qui ne change pas
- Les routes de la version 1 (`docs/api.md`) gardent leurs champs : l'interface actuelle
  fonctionne sans modification. Les nouveaux champs s'ajoutent, aucun n'est retiré ni renommé.
- Gravités, statuts, dates UTC ISO 8601, format d'erreur `{"erreur", "detail"}`, jeton Bearer.

## 2. Numéros de règles (`signature_id`)
| Plage | Usage |
|---|---|
| 1000001-1000049 | Règles Suricata locales (`config/suricata/local.rules`) |
| 9000001-9000099 | Détections de l'agent endpoint (ce ne sont pas des règles Suricata) |
| autres | Règles externes (Emerging Threats : 2000000-2999999) |

La plage endpoint a été déplacée de 2000001 (proposition initiale) à **9000001** : 2000000-2999999
est la plage des règles Emerging Threats, qu'on chargera peut-être (amélioration n° 10).

La liste complète, avec titres, gravités, explications et techniques ATT&CK, est dans
**`commun/catalogue.py`** (source unique). `GET /api/couverture` la renvoie en JSON.

## 3. Scénarios (`scenario`)
| Clé | Libellé affiché | Étapes (tactiques ATT&CK, dans l'ordre) |
|---|---|---|
| `reconnaissance` | Repérage du réseau | decouverte |
| `acces_distant` | Prise de contrôle à distance | acces_initial, acces_identifiants, persistance, elevation, commande_controle |
| `ransomware` | Rançongiciel | acces_initial, decouverte, mouvement_lateral, contournement, impact |
| `exfiltration` | Fuite de données médicales | acces_initial, collecte, exfiltration |

Les libellés des étapes sont dans `catalogue.TACTIQUES` (ex. `impact` → « Impact (chiffrement,
destruction) »). Les plans de réponse de B (`docs/plans-reponse.md`) sont indexés par ces clés.

## 4. Schéma SQLite version 2 (`docs/schema.sql`)
Migration automatique et sans perte d'une base v1 au démarrage du collecteur.
- `alerts` + `source` (`reseau`|`endpoint`), `titre` (français, peut être NULL : afficher alors
  `signature`), `appareil`, `objet`, `details` (JSON), `mitre_id`, `tactique`, `scenario`, `incident_id`.
- Nouvelles tables : `incidents`, `incident_alertes`, `capteurs`, `etat_interne`, `fim_reference`.
- `admin_log` + `acteur`, `empreinte_prec`, `empreinte` (journal chaîné, en ajout seul).

## 5. Champs ajoutés aux routes existantes
- `GET /api/alerts` : chaque alerte a en plus `signature_id, titre, source, appareil, scenario,
  mitre_id, incident_id`. Nouveaux filtres : `source`, `scenario`, `incident`.
- `GET /api/alerts/{id}` : en plus `details` (objet JSON ou null), `mitre_nom`, `tactique_libelle`.
- `GET /api/summary` : en plus `incidents_ouverts`, `score_max`.
- `GET /api/sensors/status` : en plus `capteurs` (liste, réseau compris). L'état « erreur » ne dure
  plus que **5 minutes** après la dernière erreur (point ouvert de la S4, à valider à deux).
- `GET /api/health` : `version_schema` vaut 2.

## 6. Nouvelles routes
Toutes exigent le jeton. Exemples réels (base de test).

### GET /api/incidents
Paramètres : `page`, `page_size`, `statut`, `gravite`, `scenario`, `appareil`, `ouverts=1`,
`tri=recent|score` (défaut `recent`).

    {"page": 1, "page_size": 20, "total": 3, "incidents": [
      {"id": 2, "titre": "Rançongiciel : cabinet-pc", "scenario": "ransomware",
       "scenario_libelle": "Rançongiciel", "appareil": "cabinet-pc", "statut": "a_examiner",
       "score": 85, "gravite": "eleve", "nb_alertes": 1,
       "premiere_vue": "2026-12-16T20:26:02Z", "derniere_vue": "2026-12-16T20:26:02Z"}]}

### GET /api/incidents/{id}
L'incident, plus `scenario_description`, `score_detail` (pourquoi ce score), `etapes`
(étapes du scénario observées ou non) et `alertes` (mêmes champs que la liste, plus `tactique`).

    {"id": 1, "titre": "Prise de contrôle à distance : cabinet-pc", "score": 75, "gravite": "eleve",
     "score_detail": [
       {"raison": "Alerte principale : Connexion SSH réussie après de nombreux échecs (gravité élevée)", "points": 40},
       {"raison": "Alerte supplémentaire : Connexion SSH depuis Internet", "points": 10},
       {"raison": "2 étapes du scénario observées sur 5", "points": 10},
       {"raison": "Confirmé par le réseau et par l'appareil", "points": 15}],
     "etapes": [{"tactique": "acces_initial", "libelle": "Accès initial", "observee": true}, "..."],
     "alertes": ["..."]}

Règles du `score_detail` : une ligne par détection (une même détection sur plusieurs adresses
est regroupée : « … (6 appareils ou adresses) ») ; **la somme des `points` égale toujours
`score`** ; au-delà de 100, une dernière ligne « Score plafonné à 100 » a des points négatifs.

### PATCH /api/incidents/{id}/statut
Corps `{"statut": "traitee"}`. S'applique aussi aux alertes de l'incident (une transaction),
inscrit dans le journal. Réponse : l'incident complet. Erreurs : 400, 404.

### GET /api/appareils
Score de risque par appareil = plus fort score de ses incidents ouverts. Les adresses IP connues
d'un appareil équipé de l'agent sont regroupées sous son nom.

    {"appareils": [{"appareil": "cabinet-pc", "adresses": ["192.168.1.20"], "score_risque": 85,
                    "niveau": "eleve", "incidents_ouverts": 2, "alertes_ouvertes": 3,
                    "scenarios": ["acces_distant", "ransomware"], "derniere_vue": "..."}]}

### GET /api/couverture
Pour la page « Ce que CabinetShield détecte et ne détecte pas ».

    {"scenarios": [{"scenario": "ransomware", "libelle": "Rançongiciel", "description": "...",
        "etapes": [{"tactique": "impact", "tactique_id": "TA0040", "libelle": "...",
                    "couverte": true, "detections": [{"signature_id": 9000001,
                    "titre": "Fichier appât modifié", "source": "endpoint", "gravite": "eleve",
                    "mitre_id": "T1486", "mitre_nom": "...", "vue_30j": 1,
                    "derniere_vue": "..."}]}]}],
     "limites": [{"sujet": "Trafic chiffré (HTTPS, VPN)", "explication": "..."}],
     "totaux": {"detections": 35, "reseau": 16, "endpoint": 19, "techniques": 20}}

### GET /api/journal/verification
Intégrité du journal d'audit (badge « journal intègre » dans l'interface).

    {"integre": true, "lignes": 42, "mode": "hmac", "rupture": null, "raison": null,
     "derniere_empreinte": "9c1f...", "ancres_verifiees": 12}

`mode` vaut `sans_cle` sur un poste de développement (afficher un avertissement discret).

### GET /api/journal
Paramètres `page`, `page_size`, et `contient` (texte de 1 à 64 caractères cherché dans `detail`,
ex. une adresse IP, pour une demande d'accès ; la recherche est tracée). Entrées : `id,
horodatage, acteur, action, alerte_id, detail, empreinte`, des plus récentes aux plus anciennes.
Si le début du journal a été purgé (durée de conservation), `/api/journal/verification` renvoie
aussi `point_de_reprise` (id de la dernière ligne purgée).

## 7. Base de démonstration v2
    python3 scripts/creer-base-demo.py --db /tmp/demo.db
    CS_TOKEN=jeton-de-demonstration-uniquement-0123456789 CS_ANCRES=/tmp/demo.db.ancres \
        python3 -m api --db /tmp/demo.db

Sur une machine où CabinetShield est **installé**, préfixer les deux commandes par
`CS_CLE_JOURNAL=` (vide) : la vraie clé du journal est réservée au service.

Un cabinet fictif et quatre histoires, produites par le vrai code (collecteur, agent,
corrélation, API) : repérage par un appareil inconnu (traité, il y a 2 jours), prise de
contrôle SSH du poste d'accueil (réseau + agent, score 100), rançongiciel sur le secrétariat
(score 100, en cours), fuite d'images DICOM par l'échographe (score 58). S'y ajoutent des alertes
de remplissage pour la pagination, les cas pièges de la S4 (XSS, texte très long, champs
absents), un capteur en erreur (auditd absent) et un journal chaîné avec ses ancres.

À adapter dans l'interface v1 (constaté sur cette base) : pour une alerte endpoint, afficher
`titre`, `appareil`, `objet` et `details` au lieu de « Source / Destination inconnue ».

## 8. Règles d'affichage proposées (à décider par B)
- Titre d'une alerte : `titre` s'il existe, sinon `signature` (toujours par `textContent`).
- `objet` et `details` peuvent contenir des chemins : textContent uniquement. Les fichiers patients
  apparaissent masqués (`dossiers/[d-1a2b3c4d]/[f-9f8e7d6c].txt`) : afficher tel quel et expliquer
  que le prestataire retrouve le fichier avec `cabinetshield-outils retrouver f-9f8e7d6c`.
- Score : couleur + mot (règle de la S4), jamais la couleur seule.

## 9. Points à valider à deux
1. L'état « erreur » d'un capteur limité à 5 minutes.
2. Les textes du catalogue (premier jet de A, à relire par B).
3. Durée de conservation par défaut : 180 jours (`CS_CONSERVATION_JOURS`), à justifier dans le dossier CNDP.
4. Les seuils de l'agent (20 fichiers en 60 s, entropie 7,2) : à confronter au banc d'essai de B.
