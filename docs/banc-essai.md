# Banc d'essai (tâche B12)

*Hind Zabrati (étudiante B).* Question posée : **quand une attaque a lieu, CabinetShield la
voit-il, en combien de temps, et se tait-il quand il ne se passe rien ?**

## Méthode
Sur la VM installée avec `sudo ./scripts/installer.sh --demo` :

    sudo python3 scripts/banc-essai.py --observation 60 --sortie docs/banc-essai.md

Le script :
1. joue les 4 scénarios de `scripts/simuler-attaques.sh` (paquets fabriqués, rejoués sur
   `dummy0` ; fichiers fictifs) ;
2. interroge l'API deux fois par seconde et note, pour chaque étape, si **toutes** les
   détections attendues sont apparues. Le délai va de l'action jusqu'à l'API : c'est l'attente
   réelle, à laquelle l'interface ajoute au plus 10 s (son rythme de rafraîchissement) ;
3. rejoue un trafic normal, puis observe sans attaque : toute alerte est un faux positif.

Les alertes « informatif » (ex. commande lancée avec `sudo`, dont le banc lui-même) sont de la
traçabilité : elles ne sont pas comptées. Certaines règles n'alertent qu'une fois par heure ou par
jour et par adresse : si elles ont déjà servi, l'étape est notée « non mesurable ». Pour un essai
complet, relancer Suricata avant (`sudo systemctl restart suricata`), puis attendre une minute.

## Résultats
<!-- resultats:debut -->
**À mesurer** : l'essai n'a pas encore été lancé sur la VM.
<!-- resultats:fin -->

## Limites de l'essai
- Les attaques sont **fabriquées par nous** : l'essai prouve que les règles reconnaissent ce
  qu'elles décrivent, pas qu'elles reconnaîtraient toute variante d'une vraie attaque.
- Le trafic normal rejoué est court et la VM n'a pas de port miroir : le taux de faux positifs
  dans un vrai cabinet reste **à mesurer sur place**, sur plusieurs jours.
- Les alertes de l'agent « hors des heures d'ouverture » (9000019) apparaissent si l'essai a lieu
  le soir ou le dimanche : elles figurent alors dans « autres alertes », et c'est normal.
