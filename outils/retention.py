"""Durée de conservation (loi 09-08 : données conservées le temps nécessaire, pas plus).

Les alertes et incidents TRAITÉS plus anciens que la durée choisie sont supprimés. Les alertes
non traitées ne sont jamais supprimées automatiquement : elles sont seulement comptées, pour
que le cabinet les examine. Le journal d'audit n'est jamais purgé (il prouve ce qui a été fait,
y compris les purges) ; il ne contient pas de données de patients.
"""
from commun import base as cbase
from commun.temps import il_y_a

DUREE_PAR_DEFAUT = 180   # jours ; à confirmer dans le dossier CNDP (docs/cndp/)


def purger(conn, jours=DUREE_PAR_DEFAUT, simulation=False):
    limite = il_y_a(days=jours)
    alertes = conn.execute("SELECT COUNT(*) FROM alerts WHERE statut = 'traitee' "
                           "AND derniere_vue < ?", (limite,)).fetchone()[0]
    incidents = conn.execute(
        """SELECT COUNT(*) FROM incidents WHERE statut = 'traitee' AND derniere_vue < ?
           AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.incident_id = incidents.id
                           AND (a.statut != 'traitee' OR a.derniere_vue >= ?))""",
        (limite, limite)).fetchone()[0]
    anciennes_ouvertes = conn.execute("SELECT COUNT(*) FROM alerts WHERE statut != 'traitee' "
                                      "AND derniere_vue < ?", (limite,)).fetchone()[0]
    bilan = {"jours": jours, "limite": limite, "alertes_supprimees": alertes,
             "incidents_supprimes": incidents,
             "alertes_anciennes_non_traitees": anciennes_ouvertes, "simulation": simulation}
    if simulation:
        return bilan
    with conn:
        conn.execute(
            """DELETE FROM incidents WHERE statut = 'traitee' AND derniere_vue < ?
               AND NOT EXISTS (SELECT 1 FROM alerts a WHERE a.incident_id = incidents.id
                               AND (a.statut != 'traitee' OR a.derniere_vue >= ?))""",
            (limite, limite))
        conn.execute("DELETE FROM alerts WHERE statut = 'traitee' AND derniere_vue < ?",
                     (limite,))
        cbase.journaliser(conn, "purge", None,
                          f"conservation {jours} j (avant {limite}) : {alertes} alerte(s), "
                          f"{incidents} incident(s) supprimés ; {anciennes_ouvertes} alerte(s) "
                          "ancienne(s) non traitée(s) conservée(s)")
    return bilan
