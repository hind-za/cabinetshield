# Interface web (semaine 4)

L'interface est servie par l'API elle-même : une seule application à lancer, pas de serveur web
en plus (contrainte : 1 VM, 8 Go). La page et ses fichiers sont publics (ils ne contiennent aucune
donnée) ; toutes les alertes passent par `/api` avec le jeton.

## 1. Installer (dans la VM)
    cd ~/cabinetshield
    tar xzf ~/s4-interface-web.tar.gz
    python3 -m unittest discover -s tests          # 55 tests, doit finir par OK

## 2. Lancer (inchangé)
    python3 -m collector                                       # terminal 1
    python3 -m api --token-file ~/.config/cabinetshield/jeton  # terminal 2

L'API écoute seulement sur 127.0.0.1 de la VM : on y accède par un tunnel SSH, sans rien ouvrir
dans VirtualBox.

## 3. Ouvrir l'interface (depuis le PC, pas depuis la VM)
    ssh -p 2222 -L 5000:127.0.0.1:5000 cabinetshield@127.0.0.1
Laisser cette fenêtre ouverte, puis ouvrir http://localhost:5000 dans le navigateur du PC.
Le jeton à saisir s'affiche avec : `cat ~/.config/cabinetshield/jeton` (dans la VM).

## 4. Travailler sur l'interface sans Suricata (pour le binôme UX)
    python3 scripts/creer-base-demo.py --db /tmp/demo.db
    CS_TOKEN=un-jeton-de-demo-assez-long python3 -m api --db /tmp/demo.db
Base de 34 alertes passée par le vrai collecteur, avec des cas difficiles (texte piégé,
très longue signature, adresse manquante). Les fichiers à modifier sont dans `web/`
(index.html, style.css, app.js) : recharger la page suffit, aucune compilation.

## Règles à respecter en modifiant web/
- Texte venant de l'API : `textContent` ou `createTextNode` uniquement, jamais `innerHTML`
  (les signatures viennent du trafic réseau). `tests/test_web.py` le vérifie.
- Pas de script ni de style en ligne, pas de ressource externe (la CSP les bloque).
- La couleur d'une gravité est toujours accompagnée d'un mot.
