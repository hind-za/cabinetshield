"""Construction des alertes endpoint à partir du catalogue (commun/catalogue.py)."""
import json

from commun import catalogue


def construire(sid, appareil, objet, horodatage, details=None, src_ip=None):
    """Dictionnaire prêt pour collector.stockage.enregistrer_alerte.

    Clé de déduplication : sid|appareil|objet (une même cause sur un même fichier, compte ou
    adresse incrémente le compteur au lieu de créer une nouvelle alerte).
    """
    r = catalogue.SIGNATURES[sid]
    return {
        "cle_dedup": f"{sid}|{appareil}|{objet}",
        "signature": f"CABINETSHIELD ENDPOINT {r.titre}",
        "signature_id": sid,
        "categorie": "endpoint",
        "src_ip": src_ip,
        "gravite": r.gravite,
        "confiance": r.confiance,
        "explication": r.explication,
        "action_recommandee": r.action,
        "horodatage": horodatage,
        "source": "endpoint",
        "titre": r.titre,
        "appareil": appareil,
        "objet": objet,
        "details": json.dumps(details, ensure_ascii=False, sort_keys=True) if details else None,
        "mitre_id": r.mitre,
        "tactique": r.tactique,
        "scenario": r.scenario,
    }
