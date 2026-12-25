# Interface web (`web/`)

L'interface est servie par l'API : une seule application à lancer, aucune compilation. La page et
ses fichiers sont publics (ils ne contiennent aucune donnée) ; les alertes passent par `/api` avec
le jeton.

## Travailler sans Suricata
    python3 scripts/creer-base-demo.py --db /tmp/demo.db
    CS_TOKEN=jeton-de-demonstration-uniquement-0123456789 CS_ANCRES=/tmp/demo.db.ancres \
        python3 -m api --db /tmp/demo.db

La base contient des cas difficiles : texte piégé (XSS), signature très longue, adresse manquante.
Recharger la page suffit après une modification.

## Règles à respecter
- Texte venant de l'API : `textContent` ou `createTextNode` uniquement, jamais `innerHTML` (les
  signatures viennent du trafic réseau). `tests/test_web.py` le vérifie.
- Pas de script ni de style en ligne, pas de ressource externe : la CSP les bloque.
- La couleur d'une gravité est toujours accompagnée d'un mot.
