# Répartition du travail, semaines 5 et 6

Étudiant A (ARRACH Imane) : capteur et backend. Étudiant B : interface, UX et documentation.
Les deux lots ne dépendent l'un de l'autre que par le **contrat** (`docs/contrat-s5.md`) :
A le rédige, B le relit et le valide avant de coder. B peut ensuite travailler sur l'interface
avec la base de démonstration (`scripts/creer-base-demo.py`), sans attendre le backend.

## Lot A : capteur et backend

| Sem. | Tâche | Fichiers |
|---|---|---|
| 5 | Agent endpoint : intégrité des fichiers (SHA-256, inotify, auditd), journaux d'authentification, `sudo`, nouvelles clés SSH | `endpoint/`, `config/endpoint.toml`, `config/auditd/` |
| 5 | Fichiers appâts : toute modification déclenche une alerte élevée immédiate | `endpoint/`, `scripts/creer-dossier-cabinet.py` |
| 5 | Nouvelles règles Suricata : SMB 445, RDP, DICOM 104, HL7, volume sortant | `config/suricata/local.rules` |
| 5 | Journal d'audit inviolable (chaînage HMAC-SHA-256, ancres, vérification) | `commun/journal.py`, `outils/` |
| 5 | Mesures de RAM et de CPU | `docs/mesures.md`, `scripts/mesurer-ressources.py` |
| 6 | Corrélation en incidents, score par appareil, routes `/api/incidents`, `/api/appareils`, `/api/couverture` | `collector/correlation.py`, `api/` |
| 6 | Purge selon la durée de rétention, unités `systemd`, script d'installation | `outils/`, `deploy/`, `scripts/installer.sh` |
| 6 | Tests de tout ce qui précède | `tests/` |

## Lot B : interface, UX et documentation

| Sem. | Tâche | Fichiers |
|---|---|---|
| 5 | Relire et améliorer les textes d'explication (« ce qui s'est passé », « ce que vous pouvez faire ») des nouvelles règles : premier jet écrit par A dans `commun/catalogue.py` | `docs/explications.md` |
| 5 | Plans de réponse par scénario : que faire dans les 15 premières minutes | `docs/plans-reponse.md` |
| 5 | Script de simulation d'attaques inoffensif (peut réutiliser `tests/pcaps.py`) | `scripts/simuler-attaques.sh` |
| 5 | Dossier CNDP : fiche de traitement, liste de contrôle, clarifier « l'affiche CNDP » | `docs/cndp/` |
| 6 | Interface : vue Incidents et score par appareil, badge MITRE, page Couverture, plan de réponse dans l'incident, état d'intégrité du journal | `web/`, `tests/test_web.py` |
| 6 | Rapport mensuel imprimable (feuille de style d'impression, enregistrement en PDF par le navigateur) | `web/` |
| 6 | Banc d'essai : lancer la simulation et remplir « scénario, détecté ou non, délai, faux positifs » | `docs/banc-essai.md` |

## À deux (semaine 6)
- Rapport : A rédige les parties techniques, B l'UX, la CNDP et le banc d'essai.
- Support et trame d'oral, répétition complète de la démonstration.
- Trancher les points ouverts : réouverture d'une alerte traitée, état « erreur » du capteur
  (A propose une fenêtre de 5 minutes, voir le contrat), textes des sid 1000001 et 1000003, titres en français.

## Règles de travail
- Une branche par lot (`a/...`, `b/...`), fusion dans `main` par pull request relue par l'autre.
- B ne modifie pas `api/`, `collector/`, `endpoint/`, `commun/` ; A ne modifie pas `web/`.
  Un besoin chez l'autre passe d'abord par une modification du contrat.
- Si le temps manque, on abandonne dans cet ordre : rôles lecture et administration,
  scénario « abus interne », TLS.
