"""Dates : toujours en UTC, format ISO 8601 à la seconde (ex. 2026-10-26T12:39:49Z)."""
from datetime import datetime, timedelta, timezone

FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def maintenant_utc():
    return datetime.now(timezone.utc).strftime(FORMAT)


def lire(texte):
    return datetime.strptime(texte, FORMAT).replace(tzinfo=timezone.utc)


def ecrire(dt):
    return dt.astimezone(timezone.utc).strftime(FORMAT)


def il_y_a(**duree):
    return ecrire(datetime.now(timezone.utc) - timedelta(**duree))
