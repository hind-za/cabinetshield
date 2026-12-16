# CabinetShield : point d'étape pour ma binôme (fin de semaine 5)

*Rédigé par Imane (lot A : capteur et backend), le 16 décembre 2026.*

Ce document résume ce que j'ai fait et, surtout, **ce qui t'attend** : tes tâches sont dans la
partie 3. Les mots techniques sont expliqués la première fois qu'ils apparaissent.

---

## 1. En une phrase

CabinetShield surveille le réseau **et** maintenant aussi les ordinateurs du cabinet, regroupe les
alertes en **incidents** (une « histoire d'attaque » par appareil) avec un **score de risque**
expliqué, et garde un **journal infalsifiable** de tout ce que fait le personnel.

## 2. Ce que j'ai fait (lot A)

Tout le lot A est terminé, y compris ce qui était prévu pour la semaine 6.
Tout est sur `main` (pull request n° 1), sauf la base de démonstration (pull request n° 2,
**à relire par toi**).

| Partie | En clair | Pour aller plus loin |
|---|---|---|
| **Catalogue unique** | Une seule liste de toutes les détections (16 réseau + 19 sur les postes), avec pour chacune : titre en français, gravité, explication, action conseillée, technique ATT&CK*. Le collecteur, l'agent et l'API lisent tous ce fichier. | `commun/catalogue.py` |
| **13 nouvelles règles Suricata** | Bureau à distance ouvert sur Internet, partage de fichiers Windows (SMB) exposé, images médicales (DICOM) ou messages de santé (HL7) envoyés dehors, gros volume sortant, balayage du réseau… Testées sur des captures réseau (pcap*), sans fausse alerte sur du trafic normal. | `config/suricata/local.rules`, `docs/couverture.md` |
| **Agent endpoint*** | Un programme sur chaque poste qui surveille : les **fichiers appâts*** ; les signes de **rançongiciel*** (beaucoup de fichiers modifiés d'un coup, contenu devenu aléatoire, noms en `.locked`) ; les connexions (mot de passe deviné, nouveau compte, outil de sécurité arrêté) ; les nouvelles **clés SSH***. Les noms des fichiers patients ne sont jamais écrits en clair (loi 09-08). | `docs/endpoint.md` |
| **Corrélation et score** | Les alertes d'un même scénario sur un même appareil forment un incident, avec un score de 0 à 100 détaillé ligne par ligne (la somme des lignes égale toujours le score). Une alerte réseau et une alerte du poste sur la même machine sont reliées. | `docs/correlation.md` |
| **Journal d'audit inviolable** | Chaque action (« alerte passée en traitée ») est notée et **chaînée** à la précédente avec une empreinte secrète (HMAC*) : modifier ou effacer une ligne se voit. | `docs/journal-audit.md` |
| **API version 2** | Nouvelles routes : incidents, appareils, couverture, journal. **Les anciennes routes n'ont pas changé** : ton interface actuelle marche toujours. | `docs/contrat-s5.md` |
| **Installation** | Un script installe tout ; les programmes tournent avec le minimum de droits ; les alertes traitées de plus de 180 jours sont supprimées automatiquement. | `docs/deploiement.md` |
| **Mesures** | Moins de 100 Mo de mémoire (≈ 1 % des 8 Go autorisés), 9 % d'un processeur sous très forte charge. Chiffres mesurés, pas estimés. | `docs/mesures.md` |
| **Tests** | 131 tests automatiques, tous réussis sur la VM. | `tests/` |
| **ATT&CK vérifié** | Chaque identifiant vérifié sur attack.mitre.org (version 20.1) ; un identifiant obsolète corrigé. | `docs/couverture.md` |

**\* Petit lexique**

- **Endpoint** : un ordinateur « au bout » du réseau (poste d'accueil, poste du secrétariat).
- **Fichier appât** : un faux fichier au nom attirant (« Comptabilité patients ») que personne
  n'ouvre ; s'il est touché, c'est presque sûrement une attaque.
- **Rançongiciel** (ransomware) : virus qui chiffre les fichiers pour réclamer une rançon.
- **Clé SSH** : un « badge » qui permet d'entrer sur un ordinateur sans mot de passe.
- **HMAC** : un sceau calculé avec une clé secrète ; sans la clé, impossible de le refaire.
- **ATT&CK** (MITRE) : le dictionnaire mondial des techniques d'attaque (ex. T1486 = chiffrement
  des données par un rançongiciel). Le jury connaît.
- **pcap** : un enregistrement de trafic réseau, rejouable pour tester les règles.
- **API** : la « porte » par laquelle l'interface demande les données ; protégée par un **jeton**
  (un long mot de passe envoyé à chaque demande).

---

## 3. Tes tâches (lot B)

### 🔴 À faire en premier (cette semaine, ça débloque tout le reste)

1. **Mettre ton dépôt à jour.** J'ai dû réécrire l'historique de `main` pour retirer une mention
   automatique dans deux commits. Si tu avais déjà fait `git pull` le 16/12, lance une fois
   (seulement si tu n'as pas de modifications en cours) :

        git fetch && git reset --hard origin/main

2. **Lire et valider le contrat** `docs/contrat-s5.md`. Il décrit toutes les nouvelles routes avec
   des exemples JSON. Si quelque chose ne te convient pas, on modifie le contrat ensemble avant
   de coder.
3. **Relire et approuver la pull request n° 2** (base de démonstration v2) :
   https://github.com/hind-za/cabinetshield/pull/2
4. **Décider avec moi les 4 points** de la section 9 du contrat :
    - un capteur reste « en erreur » 5 minutes après sa dernière erreur : d'accord ?
    - relire les textes d'explication du catalogue (premier jet fait par moi) ;
    - durée de conservation de 180 jours : à justifier dans le dossier CNDP ;
    - les seuils de l'agent (20 fichiers en 60 s, entropie 7,2) : à confronter à ton banc d'essai.

### Semaine 5

| # | Tâche | Fichier à produire | Détail |
|---|---|---|---|
| B1 | Relire et améliorer les **textes d'explication** des nouvelles détections | `docs/explications.md` | Les textes sont dans `commun/catalogue.py` (champs `explication` et `action`). Tu proposes tes versions dans le fichier, je les reporte dans le code (règle : tu ne modifies pas `commun/`). |
| B2 | **Plans de réponse** : que faire dans les 15 premières minutes, pour chacun des 4 scénarios | `docs/plans-reponse.md` | Scénarios : `reconnaissance`, `acces_distant`, `ransomware`, `exfiltration` (contrat, section 3). Garde ces clés : l'interface affichera le plan de l'incident. |
| B3 | **Script de simulation d'attaques**, inoffensif | `scripts/simuler-attaques.sh` | Tu peux réutiliser `tests/pcaps.py`, qui génère déjà 13 captures réseau (12 attaques et un trafic normal). |
| B4 | **Dossier CNDP** : fiche de traitement, liste de contrôle, et clarifier « l'affiche CNDP » | `docs/cndp/` | Arguments utiles : noms des fichiers patients masqués, conservation de 180 jours, interface accessible seulement par tunnel. |

### Semaine 6

| # | Tâche | Où | Ce dont tu as besoin |
|---|---|---|---|
| B5 | **Interface : vue Incidents** et **score par appareil** | `web/` | `GET /api/incidents`, `/api/incidents/{id}`, `/api/appareils` (contrat §6). Afficher le détail du score (`score_detail`) ligne par ligne. |
| B6 | **Badge MITRE** sur les alertes et les incidents | `web/` | Champs `mitre_id`, `mitre_nom`, `tactique_libelle` |
| B7 | **Page « Couverture »** : ce que CabinetShield détecte et ne détecte pas | `web/` | `GET /api/couverture` (scénarios, étapes, limites) |
| B8 | **Plan de réponse** affiché dans l'incident | `web/` | Tes plans de B2, indexés par `scenario` |
| B9 | **État d'intégrité du journal** (badge « journal intègre ») | `web/` | `GET /api/journal/verification` ; si `mode` = `sans_cle`, avertissement discret |
| B10 | **Alertes de l'agent** bien affichées | `web/` | Aujourd'hui l'interface affiche « Source / Destination inconnue » pour elles. Afficher `titre` (sinon `signature`), `appareil`, `objet`, `details`, toujours avec `textContent` (protection XSS). |
| B11 | **Rapport mensuel imprimable** | `web/` | Feuille de style d'impression, enregistrement en PDF par le navigateur |
| B12 | **Banc d'essai** : lancer ta simulation et remplir « scénario / détecté ou non / délai / faux positifs » | `docs/banc-essai.md` | Ton script B3 + l'installation réelle sur la VM |
| B13 | Tests de l'interface | `tests/test_web.py` | |

### À deux (semaine 6)
- Rapport : je rédige les parties techniques, toi l'interface, la CNDP et le banc d'essai.
- Support de présentation, trame de l'oral, répétition complète de la démonstration.
- Si le temps manque, on abandonne dans cet ordre : rôles lecture/administration, scénario
  « abus interne », TLS.

---

## 4. Pour démarrer tout de suite sur l'interface

Sur la VM, dans le dossier du dépôt :

```
python3 scripts/creer-base-demo.py --db /tmp/demo.db
CS_TOKEN=jeton-de-demonstration-uniquement-0123456789 CS_ANCRES=/tmp/demo.db.ancres \
    python3 -m api --db /tmp/demo.db
```

Puis depuis Windows, un tunnel (l'API n'écoute que sur la VM, c'est voulu) :

```
ssh -p 2222 -L 5000:127.0.0.1:5000 cabinetshield@127.0.0.1
```

et ouvre http://127.0.0.1:5000 avec le jeton ci-dessus.

La base contient un cabinet fictif avec **5 incidents** réalistes (rançongiciel sur le
secrétariat, prise de contrôle du poste d'accueil, fuite d'images par l'échographe, repérage
traité, une alerte piège XSS), des alertes pour tester la pagination, un capteur en erreur et un
journal chaîné. Tout a été produit par le vrai code : ce que tu vois est exactement ce que
l'appareil produira.

Lancer tous les tests :

```
python3 -m unittest discover -s tests
```

## 5. Règles de travail (rappel)
- Une branche par lot (`a/...` pour moi, `b/...` pour toi), fusion dans `main` par pull request
  **relue par l'autre** (le jury peut regarder l'historique).
- Tu ne modifies pas `api/`, `collector/`, `endpoint/`, `commun/` ; je ne modifie pas `web/`.
  Un besoin chez l'autre passe d'abord par une modification du contrat.

Si quelque chose n'est pas clair, écris-moi : je préfère qu'on ajuste le contrat maintenant
plutôt que de découvrir un écart la veille de la soutenance.

Imane
