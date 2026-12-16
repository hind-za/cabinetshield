"""Configuration de l'agent endpoint (fichier TOML, voir config/endpoint.toml).

Toute valeur absente prend la valeur par défaut ci-dessous : un fichier vide est valide.
"""
import copy
import glob
import os
import socket
import tomllib
from pathlib import Path

DEFAUTS = {
    "general": {
        "appareil": "",                 # vide : nom d'hôte de la machine
        # Adresses IP de cet appareil : elles relient les alertes réseau (qui voient des IP)
        # aux alertes de l'agent (qui voient le nom). Vide : variable CS_ADRESSES_APPAREIL.
        "adresses": [],
        "intervalle": 1.0,              # secondes entre deux passages
        "scan_complet_minutes": 15,     # contrôle complet (rattrape ce qu'inotify aurait raté)
        "masquer_noms_patients": True,  # ne jamais écrire un nom de fichier patient en clair
        "heures_ouverture": "08:00-19:00",
        "jours_ouverture": [1, 2, 3, 4, 5, 6],   # 1 = lundi ... 7 = dimanche
    },
    "patients": {
        "dossiers": ["/srv/cabinet/dossiers"],
        "seuil_modifications": 20,      # fichiers différents modifiés...
        "seuil_suppressions": 20,       # ... ou supprimés...
        "fenetre_secondes": 60,         # ... dans cette fenêtre
        "seuil_entropie": 7.2,          # bits par octet (8 = parfaitement aléatoire)
        "hausse_entropie": 1.5,         # hausse minimale par rapport à la référence
        "taille_max_empreinte_mo": 50,  # au-delà : empreinte partielle (début et fin)
        "extensions_compressees": [".zip", ".gz", ".7z", ".rar", ".jpg", ".jpeg", ".png",
                                   ".mp4", ".pdf", ".docx", ".xlsx", ".pptx", ".odt",
                                   ".ods", ".dcm", ".jp2"],
    },
    "appats": {
        "fichiers": [],
        "alerter_ouverture": True,
    },
    "systeme": {
        "chemins": ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers",
                    "/etc/sudoers.d", "/etc/crontab", "/etc/cron.d", "/etc/systemd/system",
                    "/etc/ssh/sshd_config", "/etc/cabinetshield", "/opt/cabinetshield"],
        "motifs_cron": ["/etc/crontab", "/etc/cron.d", "/var/spool/cron"],
    },
    "cles_ssh": {
        "motifs": ["/root/.ssh/authorized_keys", "/home/*/.ssh/authorized_keys"],
    },
    "authentification": {
        "source": "auto",               # auto | journald | fichier | aucune
        "fichier": "/var/log/auth.log",
        "seuil_echecs_ssh": 5,
        "fenetre_secondes": 120,
        "services_surveilles": ["suricata.service", "auditd.service",
                                "cabinetshield-collecteur.service",
                                "cabinetshield-endpoint.service",
                                "cabinetshield-api.service"],
    },
    "auditd": {
        "fichier": "/var/log/audit/audit.log",
    },
}


class ErreurConfig(ValueError):
    pass


def _fusion(defauts, valeurs, chemin=""):
    resultat = copy.deepcopy(defauts)
    for cle, val in valeurs.items():
        if cle not in defauts:
            raise ErreurConfig(f"option inconnue : {chemin}{cle}")
        if isinstance(defauts[cle], dict):
            if not isinstance(val, dict):
                raise ErreurConfig(f"{chemin}{cle} doit être une section")
            resultat[cle] = _fusion(defauts[cle], val, f"{chemin}{cle}.")
        else:
            attendu = type(defauts[cle])
            if attendu is float and isinstance(val, int):
                val = float(val)
            if not isinstance(val, attendu) or (attendu is int and isinstance(val, bool)):
                raise ErreurConfig(f"{chemin}{cle} doit être de type {attendu.__name__}")
            resultat[cle] = val
    return resultat


def charger(chemin=None):
    valeurs = {}
    if chemin:
        with open(chemin, "rb") as f:
            try:
                valeurs = tomllib.load(f)
            except tomllib.TOMLDecodeError as e:
                raise ErreurConfig(f"{chemin} : {e}") from e
    c = _fusion(DEFAUTS, valeurs)
    g = c["general"]
    g["appareil"] = g["appareil"] or socket.gethostname()
    if not g["adresses"]:
        g["adresses"] = os.environ.get("CS_ADRESSES_APPAREIL", "").split()
    try:
        debut, fin = g["heures_ouverture"].split("-")
        g["ouverture"] = tuple(int(x) * 60 + int(y) for x, y in
                               (debut.split(":"), fin.split(":")))
    except ValueError:
        raise ErreurConfig("general.heures_ouverture doit ressembler à 08:00-19:00")
    if c["authentification"]["source"] not in ("auto", "journald", "fichier", "aucune"):
        raise ErreurConfig("authentification.source : auto, journald, fichier ou aucune")
    c["patients"]["dossiers"] = [str(Path(d)) for d in c["patients"]["dossiers"]]
    c["appats"]["fichiers"] = [str(Path(f)) for f in c["appats"]["fichiers"]]
    return c


def fichiers_cles_ssh(config):
    """Chemins actuels des fichiers authorized_keys (les motifs * sont développés)."""
    chemins = set()
    for motif in config["cles_ssh"]["motifs"]:
        chemins.update(glob.glob(motif) if any(ch in motif for ch in "*?[") else [motif])
    return sorted(chemins)
