"""Journal d'audit inviolable (table admin_log).

Trois protections complémentaires :

1. Chaînage : chaque ligne porte empreinte = HMAC-SHA-256(clé, [empreinte_prec, contenu]).
   Modifier, supprimer, insérer ou réordonner une ligne casse la chaîne à cet endroit.
   Avec une clé secrète (fichier /etc/cabinetshield/cle-journal, lisible par le service
   seulement), quelqu'un qui n'a accès qu'à la base ne peut pas recalculer la chaîne.
2. Déclencheurs SQLite : une ligne scellée ne peut plus être modifiée ni supprimée
   (docs/schema.sql). Ils arrêtent les erreurs et les manipulations naïves.
3. Ancres : la dernière empreinte est recopiée régulièrement dans un fichier en ajout seul
   (chattr +a) hors de la base. Elles révèlent une troncature de la fin du journal, que le
   chaînage seul ne peut pas voir.

Sans clé (poste de développement, tests), le chaînage utilise une clé publique connue :
il détecte les modifications accidentelles ou naïves, mais pas un faussaire qui
recalculerait toute la chaîne. verifier() indique le mode utilisé.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path

from .temps import maintenant_utc

GENESE = "GENESE-CABINETSHIELD"
CLE_PAR_DEFAUT = Path("/etc/cabinetshield/cle-journal")
_CLE_PUBLIQUE = b"cabinetshield-journal-sans-cle"


def charger_cle(chemin=None):
    """Retourne (clé en octets, mode). mode vaut 'hmac' ou 'sans_cle'.

    Ordre : argument, variable CS_CLE_JOURNAL, /etc/cabinetshield/cle-journal.
    Une clé trop courte (moins de 32 octets) est refusée : mieux vaut une erreur visible
    qu'une fausse impression de sécurité.
    """
    chemin = chemin or os.environ.get("CS_CLE_JOURNAL")
    if chemin is None and CLE_PAR_DEFAUT.exists():
        chemin = CLE_PAR_DEFAUT
    if not chemin:
        return _CLE_PUBLIQUE, "sans_cle"
    try:
        cle = Path(chemin).read_bytes().strip()
    except PermissionError:
        # Volontairement bloquant : écrire sans la clé produirait des lignes invérifiables.
        raise PermissionError(
            f"clé du journal illisible ({chemin}). Sur un appareil installé, passer par "
            "« sudo cabinetshield-outils … » ; pour une base de test, lancer avec "
            "CS_CLE_JOURNAL= (vide, mode sans clé).") from None
    if len(cle) < 32:
        raise ValueError(f"clé du journal trop courte dans {chemin} (32 caractères minimum)")
    return cle, "hmac"


def calculer(cle, prec, horodatage, acteur, action, alerte_id, detail):
    contenu = json.dumps([prec, horodatage, acteur, action, alerte_id, detail],
                         ensure_ascii=False, separators=(",", ":"))
    return hmac.new(cle, contenu.encode("utf-8"), hashlib.sha256).hexdigest()


def installer(conn, cle):
    """Déclare la fonction SQL cs_empreinte sur cette connexion (à faire à chaque ouverture)."""
    conn.create_function("cs_empreinte", 6,
                         lambda *v: calculer(cle, *v), deterministic=True)


# L'empreinte précédente est lue DANS la même instruction que l'insertion : SQLite prend le
# verrou d'écriture au début de l'instruction, donc deux processus (API, collecteur, agent)
# ne peuvent pas chaîner sur la même ligne.
_INSERTION = """
INSERT INTO admin_log (horodatage, acteur, action, alerte_id, detail, empreinte_prec, empreinte)
SELECT :h, :acteur, :action, :alerte_id, :detail, p.e,
       cs_empreinte(p.e, :h, :acteur, :action, :alerte_id, :detail)
FROM (SELECT COALESCE((SELECT empreinte FROM admin_log ORDER BY id DESC LIMIT 1), :genese) AS e) p
"""


def ecrire(conn, acteur, action, alerte_id=None, detail=None, horodatage=None):
    """Ajoute une ligne chaînée. Ne fait pas de commit (l'appelant groupe sa transaction)."""
    conn.execute(_INSERTION, {"h": horodatage or maintenant_utc(), "acteur": acteur,
                              "action": action, "alerte_id": alerte_id, "detail": detail,
                              "genese": GENESE})


def sceller_anciennes(conn, cle):
    """Chaîne les lignes écrites avant la version 2 (empreinte NULL). Retourne leur nombre."""
    lignes = conn.execute(
        "SELECT id, horodatage, acteur, action, alerte_id, detail FROM admin_log "
        "WHERE empreinte IS NULL ORDER BY id").fetchall()
    if not lignes:
        return 0
    for l in lignes:
        prec = conn.execute("SELECT empreinte FROM admin_log WHERE id < ? AND empreinte IS NOT "
                            "NULL ORDER BY id DESC LIMIT 1", (l[0],)).fetchone()
        prec = prec[0] if prec else GENESE
        conn.execute("UPDATE admin_log SET empreinte_prec = ?, empreinte = ? WHERE id = ?",
                     (prec, calculer(cle, prec, *l[1:]), l[0]))
    return len(lignes)


def verifier(conn, cle, mode="hmac", chemin_ancres=None):
    """Vérifie toute la chaîne, puis les ancres. Ne modifie rien.

    Retourne un dictionnaire : integre (bool), lignes, mode, rupture (id ou None), raison,
    derniere_empreinte, ancres_verifiees.
    """
    prec, n, derniere_id = GENESE, 0, None
    resultat = {"integre": True, "lignes": 0, "mode": mode, "rupture": None, "raison": None,
                "derniere_empreinte": None, "ancres_verifiees": 0}
    empreintes = {}
    for l in conn.execute("SELECT id, horodatage, acteur, action, alerte_id, detail, "
                          "empreinte_prec, empreinte FROM admin_log ORDER BY id"):
        n += 1
        if l[7] is None:
            return {**resultat, "integre": False, "lignes": n, "rupture": l[0],
                    "raison": "ligne non scellée"}
        if l[6] != prec:
            return {**resultat, "integre": False, "lignes": n, "rupture": l[0],
                    "raison": "chaîne rompue : une ligne précédente a été supprimée, "
                              "insérée ou modifiée"}
        if not hmac.compare_digest(calculer(cle, l[6], *l[1:6]), l[7]):
            return {**resultat, "integre": False, "lignes": n, "rupture": l[0],
                    "raison": "contenu modifié après écriture"}
        prec, derniere_id = l[7], l[0]
        empreintes[l[0]] = l[7]
    resultat.update(lignes=n, derniere_empreinte=None if n == 0 else prec)

    if chemin_ancres and Path(chemin_ancres).exists():
        for num, ligne in enumerate(Path(chemin_ancres).read_text("utf-8").splitlines(), 1):
            morceaux = ligne.split()
            if len(morceaux) != 3:
                continue
            _, ident, emp = morceaux
            ident = int(ident)
            if empreintes.get(ident) != emp:
                raison = ("journal tronqué : l'ancre n°%d désigne la ligne %d, absente"
                          % (num, ident)) if ident not in empreintes else \
                         ("l'ancre n°%d ne correspond plus à la ligne %d : la chaîne a été "
                          "recalculée" % (num, ident))
                return {**resultat, "integre": False, "rupture": ident, "raison": raison}
            resultat["ancres_verifiees"] += 1
    resultat["derniere_id"] = derniere_id
    return resultat


def ancrer(conn, chemin_ancres):
    """Recopie la dernière empreinte dans le fichier d'ancres (ajout seul). Retourne la ligne."""
    l = conn.execute("SELECT id, empreinte FROM admin_log WHERE empreinte IS NOT NULL "
                     "ORDER BY id DESC LIMIT 1").fetchone()
    if l is None:
        return None
    ligne = f"{maintenant_utc()} {l[0]} {l[1]}"
    chemin = Path(chemin_ancres)
    if chemin.exists():
        lignes = chemin.read_text("utf-8").splitlines()
        if lignes and lignes[-1].split()[1:] == [str(l[0]), l[1]]:
            return None                  # rien de nouveau depuis la dernière ancre
    with open(chemin, "a", encoding="utf-8") as f:   # « a » : compatible avec chattr +a
        f.write(ligne + "\n")
        f.flush()
        os.fsync(f.fileno())
    return ligne
