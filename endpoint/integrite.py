"""Empreintes, entropie et masquage des noms de fichiers patients."""
import base64
import hashlib
import hmac
import math
import os
import re
from collections import Counter

BLOC = 1024 * 1024
ECHANTILLON_ENTROPIE = 64 * 1024

# Noms de fichiers laissés par les rançongiciels (note de rançon) et extensions ajoutées.
_NOTE_RANCON = re.compile(
    r"(decrypt|d[ée]chiffr|restore.?(my|your)?.?files|how.?to.?(recover|restore|decrypt)"
    r"|ransom|ran[cç]on|readme.*\.(txt|html?|hta)$|lisez.?moi.*\.(txt|html?)$|recover.?files"
    r"|^!+.*\.(txt|html?)$)", re.IGNORECASE)
EXTENSIONS_RANCONGICIEL = {
    ".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".crypto", ".cry", ".lockbit",
    ".conti", ".ryuk", ".wncry", ".wnry", ".wcry", ".locky", ".cerber", ".petya", ".akira",
    ".blackcat", ".hive", ".royal", ".medusa", ".rhysida", ".clop",
    ".ransom",
}


def ressemble_rancon(nom):
    """(motif, raison) si le nom ressemble à une note de rançon ou à une extension connue."""
    bas = nom.lower()
    for ext in EXTENSIONS_RANCONGICIEL:
        if bas.endswith(ext):
            return "extension", ext
    if _NOTE_RANCON.search(nom):
        return "note", nom
    return None


def empreinte(chemin, taille_max=None, avant_ouverture=None):
    """SHA-256 du fichier, et entropie de son début. Retourne (hex, entropie, partielle).

    Au-delà de taille_max octets, on ne hache que le premier et le dernier Mio (empreinte
    « partielle ») : une image médicale de 2 Go ne doit pas bloquer l'agent.
    avant_ouverture : fonction appelée juste avant d'ouvrir le fichier (l'agent l'utilise pour
    ne pas prendre sa propre lecture d'un fichier appât pour une intrusion).
    """
    if avant_ouverture:
        avant_ouverture(chemin)
    h = hashlib.sha256()
    with open(chemin, "rb") as f:
        debut = f.read(ECHANTILLON_ENTROPIE)
        h.update(debut)
        taille = os.fstat(f.fileno()).st_size
        partielle = taille_max is not None and taille > taille_max
        if partielle:
            f.seek(max(taille - BLOC, len(debut)))
            h.update(f.read(BLOC))
            h.update(str(taille).encode())
        else:
            for bloc in iter(lambda: f.read(BLOC), b""):
                h.update(bloc)
    return h.hexdigest(), entropie(debut), partielle


def entropie(donnees):
    """Entropie de Shannon en bits par octet : environ 4-5 pour du texte, près de 8 si chiffré."""
    if len(donnees) < 512:
        return None                     # trop court pour conclure
    n = len(donnees)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(donnees).values()), 3)


def masquer(chemin, racines, cle):
    """Nom non réversible d'un fichier patient : 'dossiers/[d-1a2b3c]/[f-9f8e7d].pdf'.

    Les noms de dossiers et de fichiers patients contiennent souvent des noms de patients :
    ils ne doivent jamais apparaître dans la base ni dans l'interface. Le code est un HMAC
    tronqué (clé du journal), donc impossible à deviner à partir d'une liste de noms. Le
    prestataire retrouve le vrai fichier sur l'appareil avec : python3 -m outils retrouver CODE.
    """
    for racine in racines:
        try:
            relatif = os.path.relpath(chemin, racine)
        except ValueError:
            continue
        if relatif.startswith(".."):
            continue
        masquees = [os.path.basename(racine)]
        if relatif == ".":
            return masquees[0]
        parties = relatif.split(os.sep)
        est_dossier = os.path.isdir(chemin)
        for i, p in enumerate(parties):
            dernier = i == len(parties) - 1 and not est_dossier
            code = code_nom(p, cle)
            if dernier:
                ext = os.path.splitext(p)[1].lower()
                ext = ext if re.fullmatch(r"\.[a-z0-9]{1,8}", ext) else ""
                masquees.append(f"[f-{code}]{ext}")
            else:
                masquees.append(f"[d-{code}]")
        return "/".join(masquees)
    return chemin


def cle_reference(chemin, cle):
    """Clé de la référence d'intégrité d'un fichier patient : 'h:' + HMAC complet du chemin.

    La table fim_reference ne garde ainsi aucun nom de patient en clair (loi 09-08,
    minimisation) ; l'agent, qui connaît la clé, retrouve la référence d'un fichier présent.
    """
    return "h:" + hmac.new(cle, b"fim:" + chemin.encode("utf-8", "surrogateescape"),
                           hashlib.sha256).hexdigest()


def code_nom(nom, cle):
    return hmac.new(cle, nom.encode("utf-8", "surrogateescape"), hashlib.sha256).hexdigest()[:8]


def empreinte_cle_ssh(ligne):
    """Empreinte d'une ligne d'authorized_keys au format d'ssh-keygen (SHA256:...)."""
    morceaux = ligne.split()
    for i, m in enumerate(morceaux):
        if m.startswith(("ssh-", "ecdsa-", "sk-")) and i + 1 < len(morceaux):
            try:
                blob = base64.b64decode(morceaux[i + 1], validate=True)
            except ValueError:
                return None, None
            commentaire = " ".join(morceaux[i + 2:])[:80]
            ff = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            return f"SHA256:{ff}", commentaire
    return None, None


def cles_ssh(chemin):
    """Dictionnaire empreinte -> commentaire des clés d'un fichier authorized_keys."""
    cles = {}
    with open(chemin, encoding="utf-8", errors="replace") as f:
        for ligne in f:
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#"):
                continue
            fp, commentaire = empreinte_cle_ssh(ligne)
            if fp:
                cles[fp] = commentaire
    return cles
