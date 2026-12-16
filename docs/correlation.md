# Corrélation des alertes en incidents (`collector/correlation.py`)

Le personnel d'un cabinet ne lira pas 40 alertes. Il lira « 2 incidents : prise de contrôle à
distance du poste d'accueil (score 75), repérage du réseau (score 20) ».

## Regroupement
Une alerte rejoint l'incident **ouvert** du même **scénario** sur le même **appareil**, vu dans
les **72 dernières heures** ; sinon un nouvel incident est créé (et journalisé).
- **Scénario** : donné par le catalogue (`commun/catalogue.py`) ; pour une règle externe, déduit
  de sa catégorie Suricata (`PAR_CATEGORIE`) ; sans scénario, l'alerte reste isolée.
- **Appareil** : pour une alerte réseau, l'appareil *du cabinet* concerné (la victime d'une
  connexion entrante, l'auteur d'un balayage ou d'une exfiltration : champ `appareil` du
  catalogue) ; pour l'agent, le nom de la machine. L'agent publie ses adresses IP
  (`alias:<ip>` dans `etat_interne`) : une alerte Suricata sur `192.168.1.20` rejoint donc
  l'incident de `cabinet-pc`. C'est ce qui permet la corroboration.
- Une alerte seulement **informative** ne crée jamais d'incident ; elle complète un incident
  existant (ex. la connexion SSH réussie qui suit une force brute).
- Une alerte rouverte alors que son incident est traité ouvre un **nouvel** incident :
  l'historique de l'ancien est conservé (`incident_alertes`).

## Score de risque (0-100), expliqué ligne par ligne
| Étape | Calcul |
|---|---|
| Valeur d'une alerte | poids de la gravité (informatif 0, faible 8, moyen 20, élevé 40) × confiance (1 ; 0,8 ; 0,5) × répétition (de ×1 à ×1,5, logarithmique) |
| Rendements décroissants | la plus forte compte entièrement, la 2e pour moitié, la 3e pour un quart… |
| Progression de l'attaque | +10 par étape du scénario observée au-delà de la première |
| Corroboration | +15 si le réseau ET l'appareil voient l'attaque |
| Fichier appât | score porté à 85 au minimum (signal quasi sans faux positif) |

Dans le détail, une même détection vue sur plusieurs adresses (ex. 6 partages SMB parcourus)
forme une seule ligne. Au-delà de 100, une ligne « Score plafonné à 100 » (points négatifs)
garantit que **la somme affichée égale toujours le score**.

Gravité de l'incident : ≥ 70 élevé, ≥ 40 moyen, ≥ 15 faible, sinon informatif.
Chaque contribution est enregistrée dans `score_detail` et affichée par l'interface : le score
n'est jamais une boîte noire.

**Exemple réel** (test `test_corroboration_reseau_et_appareil`) : SSH depuis Internet
(Suricata) puis connexion réussie après échecs (agent) sur le même poste :
40 (alerte principale) + 10 (alerte supplémentaire, 20 / 2) + 10 (2 étapes) + 15 (corroboration) = **75, élevé**.

**Pourquoi des rendements décroissants ?** Sans eux, trente alertes « faibles » de balayage
(8 points chacune) feraient 240, plafonné à 100 : un inventaire réseau légitime passerait
pour une attaque critique. Avec, elles plafonnent sous 16 (test `test_rendements_decroissants`).

## Fonctionnement incrémental
Le corrélateur ne relit que les alertes modifiées depuis son dernier passage (repère dans
`etat_interne`, clé `correlation.maj_le`, plus les alertes vues à la même seconde pour ne rien
traiter deux fois). Il tourne dans la boucle du collecteur, dans la même transaction.

## Tests
`tests/test_correlation.py` (17 tests) : regroupement, appareils distincts, informatif seul,
catégorie d'une règle externe, idempotence, répétition, réouverture, fenêtre de 72 h,
journalisation, plancher appât, corroboration via les alias, rendements décroissants,
détail du score cohérent avec le total.
