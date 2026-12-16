"""Boucle de l'agent endpoint : fichiers, authentification, auditd -> alertes SQLite.

Garanties (comme le collecteur réseau) :
- une erreur dans un capteur n'arrête jamais l'agent ; elle est visible dans /api/sensors/status ;
- les alertes et l'état de lecture (curseur journald, offset audit.log, référence d'intégrité)
  sont validés dans la même transaction : ni perte ni doublon après un arrêt brutal.
"""
import json
import logging
import signal
import threading
import time

from collector.stockage import enregistrer_alerte
from commun import base as cbase
from commun import journal
from commun.temps import maintenant_utc

from .auditd import Attribution
from .authentification import Analyse, analyser, choisir_source
from .fichiers import SurveillanceFichiers

log = logging.getLogger("cabinetshield.endpoint")

CAPTEURS = {
    "endpoint.fichiers": "Surveillance des fichiers (appâts, dossiers patients, système)",
    "endpoint.authentification": "Journaux de connexion (SSH, sudo, comptes, services)",
    "endpoint.auditd": "Attribution des modifications (auditd)",
}


class Agent:
    def __init__(self, config, chemin_db, cle=None):
        self.config = config
        self.cle = cle or journal.charger_cle()
        self.conn = cbase.ouvrir(chemin_db, "endpoint", cle=self.cle)
        self.attribution = Attribution(self.conn, config["auditd"]["fichier"])
        self.fichiers = SurveillanceFichiers(self.conn, config, self.cle[0], self.attribution)
        self.source_auth = choisir_source(self.conn, config)
        self.analyse = Analyse(config, config["general"]["appareil"])
        self.erreurs = {nom: None for nom in CAPTEURS}
        self._arret = threading.Event()
        self._derniere_sante = 0.0
        self.stats = {"alertes": 0, "evenements_fichiers": 0, "lignes_auth": 0}

    # ------------------------------------------------------------------
    def demarrer(self):
        with self.conn:
            # Alias : les alertes réseau qui visent ces adresses concernent cet appareil.
            appareil = self.config["general"]["appareil"]
            for ip in self.config["general"]["adresses"]:
                self.conn.execute("INSERT OR REPLACE INTO etat_interne VALUES (?, ?)",
                                  (f"alias:{ip}", appareil))
            self.fichiers.demarrer()
            if self.source_auth:
                # Premier démarrage : fixe la position de lecture (fin du journal) tout de suite,
                # pour ne rien perdre de ce qui s'écrit avant le premier passage.
                for programme, message, unite, t in self.source_auth.lire():
                    for evt in analyser(programme, message, unite):
                        self.analyse.traiter(evt, t)
            cbase.journaliser(self.conn, "agent_demarre", None,
                              f"appareil {self.config['general']['appareil']}, fichiers en mode "
                              f"{self.fichiers.mode}, authentification : "
                              f"{self.source_auth.nom if self.source_auth else 'aucune'}")
            self._ecrire_alertes()
            self._sante(force=True)

    def cycle(self):
        """Un passage (attend au plus general.intervalle secondes). Retourne les statistiques."""
        try:
            self.stats["evenements_fichiers"] += self.fichiers.cycle(
                self.config["general"]["intervalle"])
            self.erreurs["endpoint.fichiers"] = None
        except Exception as e:      # noqa: BLE001 - un capteur ne doit jamais arrêter l'agent
            log.exception("surveillance des fichiers")
            self.conn.rollback()
            self.erreurs["endpoint.fichiers"] = f"{type(e).__name__} : {e}"[:200]
            time.sleep(self.config["general"]["intervalle"])
        if self.source_auth:
            try:
                for programme, message, unite, t in self.source_auth.lire():
                    self.stats["lignes_auth"] += 1
                    for evt in analyser(programme, message, unite):
                        self.analyse.traiter(evt, t)
                self.erreurs["endpoint.authentification"] = self.source_auth.derniere_erreur
            except Exception as e:  # noqa: BLE001
                log.exception("journaux d'authentification")
                self.erreurs["endpoint.authentification"] = f"{type(e).__name__} : {e}"[:200]
        with self.conn:
            self._ecrire_alertes()
            self._sante()
        return self.stats

    def _ecrire_alertes(self):
        lot = self.fichiers.alertes + self.analyse.alertes
        self.fichiers.alertes, self.analyse.alertes = [], []
        for a in lot:
            enregistrer_alerte(self.conn, a)
            log.warning("alerte %s : %s (%s)", a["signature_id"], a["titre"], a["objet"])
        self.stats["alertes"] += len(lot)

    def _sante(self, force=False):
        if not force and time.monotonic() - self._derniere_sante < 5:
            return
        self._derniere_sante = time.monotonic()
        maintenant = maintenant_utc()
        infos = {
            "endpoint.fichiers": self.fichiers.etat(),
            "endpoint.authentification": {
                "source": self.source_auth.nom if self.source_auth else "aucune"},
            "endpoint.auditd": {"actif": self.attribution.actif,
                                "fichier": self.config["auditd"]["fichier"],
                                "remarque": None if self.attribution.actif else
                                "auditd absent ou illisible : alertes sans attribution"},
        }
        for nom, libelle in CAPTEURS.items():
            erreur = self.erreurs[nom]
            self.conn.execute(
                """INSERT INTO capteurs (nom, libelle, dernier_cycle, erreurs, derniere_erreur,
                                         derniere_erreur_le, info)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(nom) DO UPDATE SET libelle = excluded.libelle,
                       dernier_cycle = excluded.dernier_cycle,
                       erreurs = erreurs + excluded.erreurs,
                       derniere_erreur = COALESCE(excluded.derniere_erreur, derniere_erreur),
                       derniere_erreur_le = COALESCE(excluded.derniere_erreur_le,
                                                     derniere_erreur_le),
                       info = excluded.info""",
                (nom, libelle, maintenant, 1 if erreur else 0, erreur,
                 maintenant if erreur else None,
                 json.dumps(infos[nom], ensure_ascii=False)))

    # ------------------------------------------------------------------
    def arreter(self, *_):
        self._arret.set()

    def boucle(self):
        signal.signal(signal.SIGTERM, self.arreter)
        signal.signal(signal.SIGINT, self.arreter)
        self.demarrer()
        log.info("agent endpoint démarré")
        while not self._arret.is_set():
            try:
                self.cycle()
            except Exception:       # noqa: BLE001 - base momentanément verrouillée, etc.
                log.exception("erreur pendant le cycle (on réessaie)")
                self.conn.rollback()
                self._arret.wait(1)
        self.fermer()

    def fermer(self):
        if self.source_auth:
            self.source_auth.fermer()
        with self.conn:
            cbase.journaliser(self.conn, "agent_arrete", None, "arrêt demandé")
        self.conn.close()
        log.info("agent endpoint arrêté proprement")
