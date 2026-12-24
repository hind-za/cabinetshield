"""Dictionnaires d'explications en français (déterministes).

Principe : une alerte est un signal à vérifier, jamais la preuve d'une compromission.
Les textes ci-dessous ne doivent donc jamais affirmer qu'une attaque est prouvée.
"""
from commun.catalogue import SIGNATURES

# Niveau 1 : une entrée par signature_id. Impose la gravité (confiance « elevee »).
# Les textes viennent désormais du catalogue unique commun/catalogue.py (réseau et endpoint).
PAR_SIGNATURE = {
    sid: {"gravite": r.gravite, "explication": r.explication, "action": r.action}
    for sid, r in SIGNATURES.items()
}

# Niveau 2 : catégories Suricata connues (champ alert.category d'eve.json).
# « informatif » impose la gravité ; pour les autres, la gravité vient de Suricata.
PAR_CATEGORIE = {
    "Not Suspicious Traffic": {
        "gravite": "informatif",
        "explication": "Suricata a repéré un trafic classé comme normal ou sans risque.",
        "action": "Aucune action nécessaire.",
    },
    "Attempted Information Leak": {
        "explication": (
            "Un appareil a cherché à obtenir des informations sur le réseau. "
            "Cela peut précéder une tentative d'intrusion, sans que ce soit prouvé."
        ),
        "action": "Notez l'adresse de l'appareil source et demandez à votre prestataire "
                  "si elle est connue.",
    },
    "Attempted Reconnaissance": {
        "explication": (
            "Un appareil a exploré le réseau (recherche de services ouverts). "
            "Cela peut être un outil d'inventaire légitime ou un repérage."
        ),
        "action": "Notez l'adresse de l'appareil source et demandez à votre prestataire "
                  "si elle est connue.",
    },
    "Detection of a Network Scan": {
        "explication": "Un appareil a balayé plusieurs adresses ou ports du réseau.",
        "action": "Vérifiez si un outil d'inventaire est en cours d'utilisation.",
    },
    "A Network Trojan was detected": {
        "explication": (
            "Le trafic ressemble à celui d'un logiciel malveillant connu. "
            "Cela peut aussi être un faux positif."
        ),
        "action": "Identifiez l'appareil concerné et faites-le vérifier rapidement.",
    },
    "Potentially Bad Traffic": {
        "explication": "Suricata a repéré un trafic potentiellement indésirable.",
        "action": "Surveillez : à vérifier si l'alerte se répète.",
    },
    "Attempted Administrator Privilege Gain": {
        "explication": "Une tentative d'obtenir des droits d'administrateur a été signalée.",
        "action": "Faites vérifier l'appareil visé par la personne en charge du réseau.",
    },
    "Web Application Attack": {
        "explication": "Une requête ressemblant à une attaque contre un site ou une application a été signalée.",
        "action": "Faites vérifier l'application visée.",
    },
}

# Niveau 3 : texte générique (confiance « faible »).
GENERIQUE_EXPLICATION = (
    "Suricata a signalé une activité inhabituelle sur le réseau. "
    "Cela ne prouve pas une compromission."
)
GENERIQUE_ACTION = (
    "Notez l'appareil concerné et demandez à la personne en charge de "
    "l'informatique de vérifier si l'alerte se répète."
)

# Gravité Suricata -> gravité CabinetShield (attention : 1 = la plus forte chez Suricata).
PAR_SEVERITE_SURICATA = {3: "faible", 2: "moyen", 1: "eleve"}
