"""Journaux d'authentification : SSH, sudo, comptes créés, services de sécurité arrêtés.

Deux sources possibles, mêmes analyses :
- journald (Debian 13 par défaut, pas de /var/log/auth.log) : un processus
  « journalctl -f -o json » filtré sur les programmes utiles, repris au dernier curseur ;
- un fichier texte de type auth.log (si rsyslog est installé), repris sur inode + offset.
"""
import json
import logging
import os
import re
import shutil
import subprocess
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

from . import alertes

log = logging.getLogger("cabinetshield.endpoint.auth")

PROGRAMMES = ("sshd", "sshd-session", "sudo", "useradd", "systemd")

_SSH_ECHEC = re.compile(r"Failed (?P<methode>\S+) for (?:invalid user )?(?P<compte>\S*) "
                        r"from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
_SSH_SUCCES = re.compile(r"Accepted (?P<methode>\S+) for (?P<compte>\S+) "
                         r"from (?P<ip>[0-9A-Fa-f:.]+) port \d+")
_SUDO = re.compile(r"^\s*(?P<compte>\S+) : (?P<reste>.*)$")
_SUDO_ECHECS = re.compile(r"(?P<n>\d+) incorrect password attempts?")
_COMPTE_CREE = re.compile(r"new user: name=(?P<compte>[^,\s]+)")
_ARRET = re.compile(r"^Stopped (?P<unite>\S+\.service)")
_ARRET_SYSTEME = re.compile(r"(Stopped target|Reached target).*(Multi-User|shutdown|Shutdown|"
                            r"Power-Off|Reboot|reboot\.target|poweroff\.target)")
_SYSLOG = re.compile(r"^(?:\S+\s+\d+\s+[\d:]+|\S+T\S+)\s+\S+\s+(?P<prog>[\w.-]+)(?:\[\d+\])?:\s"
                     r"(?P<message>.*)$")


def analyser(programme, message, unite=None):
    """Transforme une ligne de journal en événements (liste de tuples). Fonction pure."""
    if programme in ("sshd", "sshd-session"):
        m = _SSH_ECHEC.search(message)
        if m:
            return [("ssh_echec", m["ip"], m["compte"] or "?", m["methode"])]
        m = _SSH_SUCCES.search(message)
        if m:
            return [("ssh_succes", m["ip"], m["compte"], m["methode"])]
    elif programme == "sudo":
        m = _SUDO.match(message)
        if not m:
            return []
        compte, reste = m["compte"], m["reste"]
        champs = dict(p.split("=", 1) for p in reste.split(" ; ") if "=" in p)
        commande = champs.get("COMMAND", "?")[:200]
        if "NOT in sudoers" in reste:
            return [("sudo_refuse", compte, commande)]
        e = _SUDO_ECHECS.search(reste)
        if e:
            return [("sudo_echec", compte, int(e["n"]), commande)]
        if reste.startswith("TTY=") or reste.startswith("PWD="):
            return [("sudo_ok", compte, champs.get("USER", "root"), commande)]
    elif programme == "useradd":
        m = _COMPTE_CREE.search(message)
        if m:
            return [("compte_cree", m["compte"])]
    elif programme == "systemd":
        if _ARRET_SYSTEME.search(message):
            return [("arret_systeme",)]
        m = _ARRET.match(message)
        if m or (unite and message.startswith("Stopped ")):
            return [("service_arrete", (m["unite"] if m else unite))]
    return []


def _horodatage(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Analyse:
    """État des analyses (fenêtres d'échecs SSH, arrêt du système en cours)."""

    def __init__(self, config, appareil):
        a = config["authentification"]
        self.seuil, self.fenetre = a["seuil_echecs_ssh"], a["fenetre_secondes"]
        self.services = set(a["services_surveilles"])
        self.appareil = appareil
        self.echecs = defaultdict(deque)       # ip -> instants des échecs
        self.comptes_essayes = defaultdict(set)
        self.alertees = {}                     # ip -> instant de la dernière alerte force brute
        self.arret_systeme = 0.0
        self.alertes = []

    def traiter(self, evenement, t):
        type_ = evenement[0]
        a = alertes.construire
        if type_ == "ssh_echec":
            _, ip, compte, methode = evenement
            file = self.echecs[ip]
            file.append(t)
            self.comptes_essayes[ip].add(compte)
            while file and file[0] < t - self.fenetre:
                file.popleft()
            if len(file) >= self.seuil:
                comptes = sorted(self.comptes_essayes[ip])[:5]
                self.alertes.append(a(9000010, self.appareil, ip, _horodatage(t), {
                    "echecs": len(file), "fenetre_secondes": self.fenetre,
                    "comptes_essayes": comptes}, src_ip=ip))
                self.alertees[ip] = t
                file.clear()
                self.comptes_essayes[ip].clear()
        elif type_ == "ssh_succes":
            _, ip, compte, methode = evenement
            recents = [x for x in self.echecs.get(ip, ()) if x >= t - 600]
            if len(recents) >= 3 or self.alertees.get(ip, 0) >= t - 600:
                self.alertes.append(a(9000011, self.appareil, f"{compte}@{ip}", _horodatage(t), {
                    "compte": compte, "methode": methode, "echecs_recents": len(recents)},
                    src_ip=ip))
            self.alertes.append(a(9000015, self.appareil, f"{compte}@{ip}", _horodatage(t),
                                  {"compte": compte, "methode": methode}, src_ip=ip))
            self.echecs.pop(ip, None)
        elif type_ == "sudo_echec":
            _, compte, n, commande = evenement
            self.alertes.append(a(9000012, self.appareil, compte, _horodatage(t),
                                  {"compte": compte, "tentatives": n, "commande": commande}))
        elif type_ == "sudo_refuse":
            _, compte, commande = evenement
            self.alertes.append(a(9000013, self.appareil, compte, _horodatage(t),
                                  {"compte": compte, "commande": commande}))
        elif type_ == "sudo_ok":
            _, compte, cible, commande = evenement
            self.alertes.append(a(9000014, self.appareil, f"{compte}->{cible}", _horodatage(t),
                                  {"compte": compte, "en_tant_que": cible,
                                   "derniere_commande": commande}))
        elif type_ == "compte_cree":
            self.alertes.append(a(9000016, self.appareil, evenement[1], _horodatage(t),
                                  {"compte": evenement[1]}))
        elif type_ == "arret_systeme":
            self.arret_systeme = t
        elif type_ == "service_arrete":
            unite = evenement[1]
            # Un arrêt normal du système arrête aussi les services : ce n'est pas une attaque.
            if unite in self.services and t - self.arret_systeme > 120:
                self.alertes.append(a(9000017, self.appareil, unite, _horodatage(t),
                                      {"service": unite}))


class SourceJournald:
    nom = "journald"

    def __init__(self, conn):
        self.conn = conn
        self.proc = None
        self.tampon = b""
        self.prochain_essai = 0.0
        self.derniere_erreur = None

    def _curseur(self):
        l = self.conn.execute("SELECT valeur FROM etat_interne WHERE cle = 'journald.curseur'"
                              ).fetchone()
        return l[0] if l else None

    def _demarrer(self):
        curseur = self._curseur()
        cmd = ["journalctl", "-f", "-o", "json", "--no-pager", "--output-fields",
               "MESSAGE,SYSLOG_IDENTIFIER,UNIT"]
        cmd += [f"--after-cursor={curseur}"] if curseur else ["-n", "0"]
        cmd += [f"SYSLOG_IDENTIFIER={p}" for p in PROGRAMMES]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        import fcntl                       # Linux seulement (import tardif : tests sous Windows)
        fd = self.proc.stdout.fileno()
        fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) | os.O_NONBLOCK)

    def lire(self):
        """Lignes disponibles : liste de (programme, message, unite, instant)."""
        if self.proc is None or self.proc.poll() is not None:
            if self.proc is not None:
                self.derniere_erreur = f"journalctl arrêté (code {self.proc.returncode})"
                self.proc = None
            if time.monotonic() < self.prochain_essai:
                return []
            self.prochain_essai = time.monotonic() + 10
            try:
                self._demarrer()
            except OSError as e:
                self.derniere_erreur = f"journalctl indisponible : {e}"
                return []
        try:
            morceau = os.read(self.proc.stdout.fileno(), 1024 * 1024)
        except BlockingIOError:
            return []
        self.tampon += morceau
        *lignes, self.tampon = self.tampon.split(b"\n")
        resultat, curseur = [], None
        for brute in lignes:
            try:
                e = json.loads(brute)
            except ValueError:
                continue
            message = e.get("MESSAGE")
            if isinstance(message, list):        # message non UTF-8 : tableau d'octets
                message = bytes(message).decode("utf-8", "replace")
            if not isinstance(message, str):
                continue
            t = int(e.get("__REALTIME_TIMESTAMP", time.time() * 1e6)) / 1e6
            resultat.append((e.get("SYSLOG_IDENTIFIER", ""), message, e.get("UNIT"), t))
            curseur = e.get("__CURSOR", curseur)
        if curseur:
            self.conn.execute("INSERT OR REPLACE INTO etat_interne VALUES ('journald.curseur', ?)",
                              (curseur,))
        self.derniere_erreur = None
        return resultat

    def fermer(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class SourceFichier:
    nom = "fichier"

    def __init__(self, conn, chemin):
        self.conn, self.chemin = conn, chemin
        self.derniere_erreur = None

    def lire(self):
        try:
            f = open(self.chemin, "rb")
        except OSError as e:
            self.derniere_erreur = f"{self.chemin} illisible : {e.strerror or e}"
            return []
        self.derniere_erreur = None
        with f:
            st = os.fstat(f.fileno())
            l = self.conn.execute("SELECT valeur FROM etat_interne WHERE cle = 'authlog.position'"
                                  ).fetchone()
            if l is None:
                inode, offset = st.st_ino, st.st_size     # premier démarrage : pas d'historique
            else:
                inode, offset = (int(x) for x in l[0].split(":"))
                if inode != st.st_ino or st.st_size < offset:
                    offset = 0
            f.seek(offset)
            resultat = []
            for brute in f:
                if not brute.endswith(b"\n"):
                    break
                offset += len(brute)
                m = _SYSLOG.match(brute.decode("utf-8", "replace").rstrip("\n"))
                if m:
                    resultat.append((m["prog"], m["message"], None, time.time()))
        self.conn.execute("INSERT OR REPLACE INTO etat_interne VALUES ('authlog.position', ?)",
                          (f"{st.st_ino}:{offset}",))
        return resultat

    def fermer(self):
        pass


def choisir_source(conn, config):
    a = config["authentification"]
    source = a["source"]
    if source == "auto":
        source = "journald" if shutil.which("journalctl") else (
            "fichier" if os.path.exists(a["fichier"]) else "aucune")
    if source == "journald":
        return SourceJournald(conn)
    if source == "fichier":
        return SourceFichier(conn, a["fichier"])
    return None
