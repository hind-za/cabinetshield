-- CabinetShield : schéma SQLite, version 2 (voir docs/contrat-s5.md)
-- Dates en UTC, format ISO 8601 (ex. 2026-10-26T12:39:49Z)
-- Une base en version 1 est migrée automatiquement par commun/base.py AVANT ce script.
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    version     INTEGER NOT NULL,
    applied_at  TEXT NOT NULL
);
INSERT INTO schema_meta (version, applied_at)
SELECT 2, strftime('%Y-%m-%dT%H:%M:%SZ','now')
WHERE NOT EXISTS (SELECT 1 FROM schema_meta WHERE version = 2);

-- Incidents : alertes regroupées par scénario d'attaque et par appareil (collector/correlation.py)
CREATE TABLE IF NOT EXISTS incidents (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario     TEXT NOT NULL,   -- clé de commun/catalogue.py SCENARIOS
    appareil     TEXT NOT NULL,   -- adresse IP ou nom d'hôte de l'appareil du cabinet concerné
    titre        TEXT NOT NULL,
    statut       TEXT NOT NULL DEFAULT 'a_examiner'
                 CHECK (statut IN ('a_examiner','en_cours','traitee')),
    score        INTEGER NOT NULL DEFAULT 0 CHECK (score BETWEEN 0 AND 100),
    gravite      TEXT NOT NULL CHECK (gravite IN ('informatif','faible','moyen','eleve')),
    score_detail TEXT NOT NULL DEFAULT '[]',  -- JSON : [{"raison": "...", "points": 35}, ...]
    etapes       TEXT NOT NULL DEFAULT '[]',  -- JSON : étapes du scénario observées
    nb_alertes   INTEGER NOT NULL DEFAULT 0,
    premiere_vue TEXT NOT NULL,
    derniere_vue TEXT NOT NULL,
    maj_le       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_cle ON incidents (scenario, appareil, statut);
CREATE INDEX IF NOT EXISTS idx_incidents_derniere_vue ON incidents (derniere_vue);

CREATE TABLE IF NOT EXISTS alerts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    cle_dedup          TEXT NOT NULL UNIQUE,  -- réseau : sid|src_ip|dest_ip|dest_port ; endpoint : sid|appareil|objet
    premiere_vue       TEXT NOT NULL,
    derniere_vue       TEXT NOT NULL,
    compteur           INTEGER NOT NULL DEFAULT 1 CHECK (compteur >= 1),
    signature          TEXT NOT NULL,
    signature_id       INTEGER,
    categorie          TEXT,
    proto              TEXT,
    src_ip             TEXT,
    src_port           INTEGER,
    dest_ip            TEXT,
    dest_port          INTEGER,
    gravite_suricata   INTEGER CHECK (gravite_suricata BETWEEN 1 AND 3),
    gravite            TEXT NOT NULL CHECK (gravite IN ('informatif','faible','moyen','eleve')),
    confiance          TEXT NOT NULL CHECK (confiance IN ('faible','moyenne','elevee')),
    explication        TEXT NOT NULL,
    action_recommandee TEXT NOT NULL,
    statut             TEXT NOT NULL DEFAULT 'a_examiner'
                       CHECK (statut IN ('a_examiner','en_cours','traitee')),
    maj_le             TEXT NOT NULL,
    -- Ajouts de la version 2
    source             TEXT NOT NULL DEFAULT 'reseau' CHECK (source IN ('reseau','endpoint')),
    titre              TEXT,     -- titre en français (catalogue) ; NULL : afficher signature
    appareil           TEXT,     -- appareil du cabinet concerné (IP ou nom d'hôte)
    objet              TEXT,     -- endpoint : fichier, compte ou adresse concernés
    details            TEXT,     -- JSON : informations techniques complémentaires
    mitre_id           TEXT,
    tactique           TEXT,
    scenario           TEXT,
    incident_id        INTEGER REFERENCES incidents(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_derniere_vue ON alerts (derniere_vue);
CREATE INDEX IF NOT EXISTS idx_alerts_gravite ON alerts (gravite);
CREATE INDEX IF NOT EXISTS idx_alerts_statut ON alerts (statut);
CREATE INDEX IF NOT EXISTS idx_alerts_maj_le ON alerts (maj_le);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts (incident_id);

-- Historique : une alerte peut avoir appartenu à plusieurs incidents successifs
CREATE TABLE IF NOT EXISTS incident_alertes (
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    alerte_id   INTEGER NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    ajoutee_le  TEXT NOT NULL,
    PRIMARY KEY (incident_id, alerte_id)
);

-- Une seule ligne (id = 1) : position de lecture et santé du collecteur réseau
CREATE TABLE IF NOT EXISTS collector_state (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    fichier_inode      INTEGER,
    offset_octets      INTEGER NOT NULL DEFAULT 0,
    dernier_cycle      TEXT,     -- dernier passage du collecteur (signal de vie)
    dernier_evenement  TEXT,     -- dernier événement lu dans eve.json
    erreurs_lecture    INTEGER NOT NULL DEFAULT 0,
    derniere_erreur    TEXT,
    derniere_erreur_le TEXT      -- v2 : l'état « erreur » ne dure que 5 minutes après l'erreur
);
INSERT OR IGNORE INTO collector_state (id) VALUES (1);

-- v2 : santé des autres capteurs (endpoint.fichiers, endpoint.authentification, endpoint.auditd)
CREATE TABLE IF NOT EXISTS capteurs (
    nom                TEXT PRIMARY KEY,
    libelle            TEXT NOT NULL,
    dernier_cycle      TEXT,
    erreurs            INTEGER NOT NULL DEFAULT 0,
    derniere_erreur    TEXT,
    derniere_erreur_le TEXT,
    info               TEXT      -- JSON : ex. {"fichiers_surveilles": 120, "mode": "inotify"}
);

-- v2 : petites valeurs d'état persistantes (curseur journald, offset audit.log, corrélation)
CREATE TABLE IF NOT EXISTS etat_interne (
    cle    TEXT PRIMARY KEY,
    valeur TEXT
);

-- v2 : référence d'intégrité des fichiers surveillés par l'agent endpoint
CREATE TABLE IF NOT EXISTS fim_reference (
    chemin   TEXT PRIMARY KEY,  -- fichier patient : 'h:' + HMAC du chemin (jamais en clair)
    groupe   TEXT NOT NULL,     -- patients | appats | systeme | cles_ssh
    sha256   TEXT,
    taille   INTEGER,
    mtime_ns INTEGER,
    inode    INTEGER,
    mode     INTEGER,
    uid      INTEGER,
    entropie REAL,              -- bits par octet sur les 64 premiers Kio (0 à 8)
    maj_le   TEXT NOT NULL
);

-- Journal d'audit : en ajout seul, chaîné par HMAC-SHA-256 (commun/journal.py)
CREATE TABLE IF NOT EXISTS admin_log (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    horodatage     TEXT NOT NULL,
    action         TEXT NOT NULL,   -- ex. changement_statut, purge, connexion_refusee
    alerte_id      INTEGER,
    detail         TEXT,
    -- Ajouts de la version 2
    acteur         TEXT,            -- api | collecteur | endpoint | outils | migration
    empreinte_prec TEXT,            -- empreinte de la ligne précédente
    empreinte      TEXT             -- HMAC(clé, empreinte_prec + contenu de la ligne)
);
-- Une ligne scellée ne se modifie plus ; aucune ligne ne se supprime.
-- (Un administrateur de la base peut retirer ces déclencheurs, mais le chaînage le révèle.)
CREATE TRIGGER IF NOT EXISTS admin_log_ajout_seul_maj
BEFORE UPDATE ON admin_log WHEN OLD.empreinte IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'admin_log est en ajout seul'); END;
CREATE TRIGGER IF NOT EXISTS admin_log_ajout_seul_sup
BEFORE DELETE ON admin_log
BEGIN SELECT RAISE(ABORT, 'admin_log est en ajout seul'); END;
