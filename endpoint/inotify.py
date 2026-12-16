"""inotify (Linux) par ctypes : surveillance des fichiers en temps réel, sans dépendance.

Si inotify n'est pas disponible (autre système, limite de surveillances atteinte), l'agent
passe en mode « scrutation » : il compare régulièrement les fichiers à leur référence.
"""
import ctypes
import ctypes.util
import os
import select
import struct

IN_ACCESS, IN_MODIFY, IN_ATTRIB = 0x1, 0x2, 0x4
IN_CLOSE_WRITE, IN_CLOSE_NOWRITE, IN_OPEN = 0x8, 0x10, 0x20
IN_MOVED_FROM, IN_MOVED_TO, IN_CREATE, IN_DELETE = 0x40, 0x80, 0x100, 0x200
IN_DELETE_SELF, IN_MOVE_SELF = 0x400, 0x800
IN_Q_OVERFLOW, IN_IGNORED, IN_ISDIR = 0x4000, 0x8000, 0x40000000
_IN_NONBLOCK, _IN_CLOEXEC = 0o4000, 0o2000000

MASQUE_ECRITURE = (IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE
                   | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF)
_ENTETE = struct.Struct("iIII")


class InotifyIndisponible(OSError):
    pass


class Inotify:
    def __init__(self):
        nom = ctypes.util.find_library("c")
        try:
            libc = ctypes.CDLL(nom or "libc.so.6", use_errno=True)
            self._init = libc.inotify_init1
            self._ajout = libc.inotify_add_watch
            self._retrait = libc.inotify_rm_watch
        except (OSError, AttributeError) as e:
            raise InotifyIndisponible(f"inotify absent : {e}") from e
        self._ajout.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32)
        self._ajout.restype = ctypes.c_int
        self.fd = self._init(_IN_NONBLOCK | _IN_CLOEXEC)
        if self.fd < 0:
            raise InotifyIndisponible(f"inotify_init1 : {os.strerror(ctypes.get_errno())}")
        self.dossiers = {}    # descripteur de surveillance -> dossier
        self.par_dossier = {}

    def surveiller(self, dossier, masque):
        """Ajoute (ou met à jour) la surveillance d'un dossier. Lève OSError en cas d'échec."""
        wd = self._ajout(self.fd, os.fsencode(dossier), masque)
        if wd < 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), dossier)
        self.dossiers[wd] = dossier
        self.par_dossier[dossier] = wd
        return wd

    def nombre(self):
        return len(self.dossiers)

    def lire(self, delai=0.0):
        """Événements disponibles : liste de (chemin, masque, cookie). Attend au plus delai s."""
        prets, _, _ = select.select([self.fd], [], [], delai)
        if not prets:
            return []
        evenements = []
        while True:
            try:
                donnees = os.read(self.fd, 256 * 1024)
            except BlockingIOError:
                break
            i = 0
            while i + _ENTETE.size <= len(donnees):
                wd, masque, cookie, longueur = _ENTETE.unpack_from(donnees, i)
                nom = donnees[i + _ENTETE.size:i + _ENTETE.size + longueur].rstrip(b"\0")
                i += _ENTETE.size + longueur
                if masque & IN_Q_OVERFLOW:
                    evenements.append((None, masque, 0))
                    continue
                dossier = self.dossiers.get(wd)
                if masque & IN_IGNORED:
                    if dossier is not None:
                        self.dossiers.pop(wd, None)
                        self.par_dossier.pop(dossier, None)
                    continue
                if dossier is None:
                    continue
                chemin = os.path.join(dossier, os.fsdecode(nom)) if nom else dossier
                evenements.append((chemin, masque, cookie))
            if len(donnees) < 256 * 1024:
                break
        return evenements

    def fermer(self):
        os.close(self.fd)
