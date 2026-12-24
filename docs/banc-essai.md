# Banc d'essai (tâche B12)

*Hind Zabrati (étudiante B).* Question posée : **quand une attaque a lieu, CabinetShield la
voit-il, en combien de temps, et se tait-il quand il ne se passe rien ?**

## Méthode
Sur la VM installée avec `sudo ./scripts/installer.sh --demo` :

    sudo python3 scripts/banc-essai.py --observation 15 --sortie docs/banc-essai.md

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
*Mesuré le 24/12/2026 à 11:43 sur cabinetshield (6.12.113+deb13-amd64).*

| Scénario | Étape simulée | Détections attendues | Détecté | Délai |
|---|---|---|---|---|
| Repérage du réseau | Balayage de ports | 1000022 | oui | 1,0 s |
| Prise de contrôle à distance | SSH depuis Internet | 1000016 | oui | 1,3 s |
| Prise de contrôle à distance | Bureau à distance depuis Internet | 1000013 | oui | 1,3 s |
| Prise de contrôle à distance | Mots de passe essayés en rafale (RDP) | 1000014 | oui | 0,8 s |
| Rançongiciel | Partage Windows contacté depuis Internet | 1000010 | oui | 0,8 s |
| Rançongiciel | Ancien protocole SMBv1 | 1000012 | oui | 0,5 s |
| Rançongiciel | Recherche de partages sur le réseau | 1000011 | oui | 0,5 s |
| Rançongiciel | Bureau à distance entre deux postes | 1000015 | oui | 1,5 s |
| Rançongiciel | 25 fichiers fictifs chiffrés et renommés | 9000004, 9000005, 9000006 | oui | 1,1 s |
| Rançongiciel | Fichier appât modifié | 9000001 | oui | 0,4 s |
| Fuite de données médicales | Serveur d'images contacté depuis Internet | 1000019 | oui | 1,1 s |
| Fuite de données médicales | Images DICOM envoyées dehors | 1000017 | oui | 0,9 s |
| Fuite de données médicales | DICOM caché sur un autre port | 1000018 | oui | 1,0 s |
| Fuite de données médicales | Messages HL7 envoyés dehors | 1000020 | oui | 1,1 s |
| Rançongiciel | Suppression massive de fichiers | 9000009 | oui | 0,5 s |

**Étapes détectées : 15 sur 15 mesurables**, délai médian 1,0 s, maximum 1,5 s.

**Autres alertes pendant la simulation :** aucune.

**Faux positifs** (trafic normal rejoué, puis 15 min sans attaque) : aucun.
<!-- resultats:fin -->

Un premier essai, le même jour, avait donné le même taux (15 sur 15, délai médian 0,9 s, maximum
1,6 s), avec une minute d'observation. L'alerte 9000003 (appât ouvert) s'y ajoutait : l'agent la
remplace par 9000001 (appât modifié) quand il lit l'ouverture et l'écriture en même temps, et
signale les deux sinon. Ce n'est pas un faux positif.

## Limites de l'essai
- Les attaques sont **fabriquées par nous** : l'essai prouve que les règles reconnaissent ce
  qu'elles décrivent, pas qu'elles reconnaîtraient toute variante d'une vraie attaque.
- Le trafic normal rejoué est court et la VM n'a pas de port miroir : le taux de faux positifs
  dans un vrai cabinet reste **à mesurer sur place**, sur plusieurs jours.
- Les alertes de l'agent « hors des heures d'ouverture » (9000019) apparaissent si l'essai a lieu
  le soir ou le dimanche : elles figurent alors dans « autres alertes », et c'est normal.
