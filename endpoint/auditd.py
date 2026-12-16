"""Lecture d'audit.log (auditd) : qui a modifié un fichier surveillé ?

inotify dit QUEL fichier a changé ; auditd dit QUI : le compte de connexion d'origine
(auid, conservé même après sudo), le compte effectif et le programme. L'agent ajoute ces
informations aux alertes de fichiers. Les règles d'audit sont dans
config/auditd/cabinetshield.rules (clés commençant par « cs_ »).

Sans auditd, l'agent fonctionne normalement : les alertes n'ont simplement pas ces détails.
"""
import os
import pwd
import re
import time
from collections import OrderedDict

_ENREGISTREMENT = re.compile(r"^type=(\w+) msg=audit\((\d+)\.\d+:(\d+)\): (.*)$")
_CHAMP = re.compile(r'(\w+)=("([^"]*)"|\S+)')
TAILLE_CACHE = 4096
VALIDITE = 30          # secondes pendant lesquelles une attribution reste utilisable


def _decoder(valeur):
    """auditd écrit en hexadécimal les noms qui contiennent des espaces ou des accents."""
    if valeur and re.fullmatch(r"(?:[0-9A-F]{2})+", valeur):
        try:
            return bytes.fromhex(valeur).decode("utf-8", "replace")
        except ValueError:
            pass
    return valeur


def _champs(texte):
    return {m.group(1): (m.group(3) if m.group(3) is not None else m.group(2))
            for m in _CHAMP.finditer(texte)}


def _compte(uid):
    if uid in (None, "", "4294967295", "-1", "unset"):
        return None
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError):
        return f"uid {uid}"


class Attribution:
    def __init__(self, conn, chemin):
        self.conn, self.chemin = conn, chemin
        self.cache = OrderedDict()          # chemin -> {utilisateur, ...}
        self._en_cours = {}                 # numéro d'événement -> enregistrements
        self.actif, self.derniere_erreur = False, None

    def _etat(self):
        l = self.conn.execute("SELECT valeur FROM etat_interne WHERE cle = 'auditd.position'"
                              ).fetchone()
        return tuple(int(x) for x in l[0].split(":")) if l else (None, None)

    def lire(self):
        """Lit la suite d'audit.log. Retourne le nombre d'enregistrements lus."""
        try:
            f = open(self.chemin, "rb")
        except OSError as e:
            self.actif, self.derniere_erreur = False, e.strerror or str(e)
            return 0
        self.actif, self.derniere_erreur = True, None
        with f:
            st = os.fstat(f.fileno())
            inode, offset = self._etat()
            if inode is None:
                offset = st.st_size           # premier démarrage : on ne relit pas l'historique
            elif inode != st.st_ino or st.st_size < offset:
                offset = 0                    # rotation du journal
            f.seek(offset)
            n = 0
            for brute in f:
                if not brute.endswith(b"\n"):
                    break
                offset += len(brute)
                n += 1
                self._ligne(brute.decode("utf-8", "replace").rstrip("\n"))
        self.conn.execute("INSERT OR REPLACE INTO etat_interne VALUES ('auditd.position', ?)",
                          (f"{st.st_ino}:{offset}",))
        return n

    def _ligne(self, ligne):
        m = _ENREGISTREMENT.match(ligne)
        if not m:
            return
        type_, instant, serie, reste = m.group(1), int(m.group(2)), m.group(3), m.group(4)
        if type_ == "EOE":
            self._terminer(serie)
            return
        evt = self._en_cours.setdefault(serie, {"instant": instant, "syscall": None,
                                                "chemins": [], "cwd": None})
        champs = _champs(reste)
        if type_ == "SYSCALL":
            evt["syscall"] = champs
        elif type_ == "CWD":
            evt["cwd"] = _decoder(champs.get("cwd"))
        elif type_ == "PATH" and champs.get("nametype") != "PARENT":
            evt["chemins"].append(_decoder(champs.get("name")))
        if len(self._en_cours) > 256:          # événements jamais terminés : on oublie
            self._en_cours.pop(next(iter(self._en_cours)))

    def _terminer(self, serie):
        evt = self._en_cours.pop(serie, None)
        if not evt or not evt["syscall"]:
            return
        s = evt["syscall"]
        if not (s.get("key") or "").startswith("cs_"):
            return
        info = {"utilisateur": _compte(s.get("auid")),
                "compte_effectif": _compte(s.get("euid") or s.get("uid")),
                "programme": _decoder(s.get("exe")), "commande": _decoder(s.get("comm")),
                "instant": evt["instant"]}
        for c in evt["chemins"]:
            if not c:
                continue
            if not os.path.isabs(c) and evt["cwd"]:
                c = os.path.normpath(os.path.join(evt["cwd"], c))
            self.cache[c] = info
            self.cache.move_to_end(c)
        while len(self.cache) > TAILLE_CACHE:
            self.cache.popitem(last=False)

    def qui(self, chemin, t=None):
        """Détails d'attribution récents pour ce fichier, ou None."""
        info = self.cache.get(chemin)
        if not info or abs((t or time.time()) - info["instant"]) > VALIDITE:
            return None
        return {k: v for k, v in info.items() if v and k != "instant"}
