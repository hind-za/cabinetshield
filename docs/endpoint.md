# Agent endpoint (`endpoint/`)

Suricata voit le réseau ; il ne voit ni un fichier chiffré sur le disque, ni une connexion
réussie avec un mot de passe volé, ni une clé SSH ajoutée. L'agent comble ce manque sur la
machine où il tourne, sans dépendance externe (bibliothèque standard Python 3.13).

## Ce qu'il surveille
| Capteur | Méthode | Détections |
|---|---|---|
| Dossiers patients | inotify + contrôle complet toutes les 15 min | 9000004 modifications en masse, 9000005 contenu devenu aléatoire, 9000006 nom de rançongiciel, 9000009 suppressions en masse, 9000019 hors des heures d'ouverture |
| Fichiers appâts | inotify (ouverture, écriture, suppression) | 9000001 modifié, 9000002 supprimé/renommé, 9000003 ouvert |
| Fichiers système | inotify + empreinte SHA-256 | 9000007 (`/etc/passwd`, sudoers, unités systemd…), 9000018 tâche planifiée |
| Clés SSH autorisées | comparaison des empreintes de clés | 9000008 nouvelle clé (empreinte identique à `ssh-keygen -lf`) |
| Authentifications | journald (`journalctl -f -o json`), sinon auth.log | 9000010 force brute, 9000011 succès après échecs, 9000012-14 sudo, 9000015 connexion (trace), 9000016 compte créé, 9000017 service de sécurité arrêté |
| Attribution | auditd (clés `cs_*`), facultatif | ajoute « programme » et « utilisateur » aux alertes fichiers |

## Choix de conception (à présenter en soutenance)
1. **Pas de faux positif au démarrage.** Le premier passage construit la référence en silence
   (`reference_integrite_creee` dans le journal) ; seules les différences ultérieures alertent.
   Un changement fait pendant que l'agent était arrêté est rattrapé au redémarrage.
2. **Une alerte par attaque, pas par fichier.** 25 fichiers chiffrés donnent une alerte 9000005
   avec `compteur = 25`, pas 25 alertes : l'interface reste lisible pendant une attaque.
3. **Les imports ne sont pas des attaques.** Seuls les fichiers qui existaient déjà comptent dans
   le seuil de modifications en masse : importer 300 images DICOM ne déclenche rien.
4. **Les renommages sont suivis** grâce au « cookie » inotify qui relie `MOVED_FROM` et
   `MOVED_TO` : `suivi.txt → suivi.txt.locked` garde la référence de `suivi.txt`, ce qui permet de
   voir que le contenu est devenu aléatoire. L'enregistrement « atomique » des logiciels (fichier
   temporaire puis renommage) n'est pas compté comme un renommage suspect.
5. **Entropie mesurée, pas devinée.** Un fichier dont l'entropie passe au-dessus de 7,2 bits/octet
   avec une hausse d'au moins 1,5 par rapport à la référence est suspect. Les formats déjà
   compressés (PDF, DOCX, JPEG, DICOM…) sont exclus de ce test, sinon chaque radio alerterait.
6. **Protection des données de santé (loi 09-08, CNDP).** Un nom de fichier patient n'est jamais
   écrit en clair dans la base : `dossiers/BENNANI Fatima/cr.pdf` devient
   `dossiers/[d-1a2b3c4d]/[f-9f8e7d6c].pdf` (HMAC-SHA-256 avec la clé du journal, tronqué).
   Le prestataire retrouve le fichier sur la machine : `cabinetshield-outils retrouver f-9f8e7d6c`.
   La table de référence de l'agent (`fim_reference`) ne garde pas non plus le chemin : seulement
   `h:` + le HMAC-SHA-256 complet du chemin. Une base créée avant ce changement est convertie au
   démarrage suivant (ligne `reference_integrite_convertie` dans le journal d'audit). Limite : un
   fichier supprimé pendant que l'agent était arrêté n'a plus de nom connu ; l'alerte 9000009
   porte alors sur le dossier patient surveillé, sans exemples.
7. **Moindre privilège.** Le service tourne sous le compte système `cabinetshield-svc` avec la seule
   capacité `CAP_DAC_READ_SEARCH` (lire sans modifier), sans réseau (`PrivateNetwork=yes`),
   `/home` en lecture seule. Il ne peut ni modifier ni supprimer un fichier patient.
8. **Robuste.** Débordement de la file inotify → contrôle complet. inotify indisponible →
   mode « scrutation » (contrôle complet à chaque passage). Positions de lecture (journald,
   audit.log) conservées dans `etat_interne` : rien n'est perdu ni compté deux fois au redémarrage.
9. **Sa propre santé est visible.** Chaque capteur écrit son état toutes les 5 s dans la table
   `capteurs` (affichée par `/api/sensors/status`). Arrêter l'agent est lui-même détecté (9000017).

## Fichiers appâts (« canaris »)
Des fichiers au nom attirant (`!000_Comptabilite_patients_2026.xlsx`) que personne n'ouvre en temps normal.
Un rançongiciel parcourt les dossiers dans l'ordre alphabétique : il les touche en premier.
`scripts/creer-dossier-cabinet.py` en crée trois et écrit la configuration correspondante.
Un appât touché porte le score de l'incident à 85 au minimum (voir `docs/correlation.md`).

## Configuration
`config/endpoint.toml` (installé dans `/etc/cabinetshield/endpoint.toml`). Une option inconnue
ou du mauvais type empêche le démarrage avec un message clair, plutôt qu'une surveillance
silencieusement désactivée. Valeurs par défaut : `endpoint/config.py`.

    python3 -m endpoint --config config/endpoint.toml --db /tmp/cs.db --une-fois   # un passage
    python3 -m endpoint --config config/endpoint.toml --db /tmp/cs.db              # en continu

## Limites connues
- Un attaquant root peut arrêter l'agent : on le détecte (9000017), on ne l'empêche pas.
- Le contrôle par empreinte des gros fichiers (> 50 Mo) ne lit que le début et la fin.
- L'attribution (quel programme ?) demande auditd, donc l'installation en root.
- Seuils (20 fichiers / 60 s, entropie 7,2) à confronter au banc d'essai de l'étudiant B.

## Tests
`tests/test_endpoint.py` : 13 tests unitaires (toutes plateformes) et 12 tests d'intégration
sous Linux, sur un vrai dossier avec inotify : appât modifié détecté en moins d'une seconde,
rançongiciel simulé, import massif sans alerte, clé SSH, auth.log, attribution auditd,
changement pendant l'arrêt de l'agent.
