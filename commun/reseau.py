"""Appartenance d'une adresse au réseau du cabinet (équivalent du HOME_NET de Suricata)."""
import ipaddress
import os
from functools import lru_cache

HOME_NET_DEFAUT = "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"


@lru_cache(maxsize=1)
def _reseaux(texte):
    return tuple(ipaddress.ip_network(x.strip(), strict=False)
                 for x in texte.split(",") if x.strip())


def est_interne(ip):
    if not ip:
        return False
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(adresse in r for r in _reseaux(os.environ.get("CS_HOME_NET", HOME_NET_DEFAUT)))


def appareil_concerne(role, src_ip, dest_ip):
    """L'appareil du cabinet concerné par une alerte réseau (role : src, dest ou auto)."""
    if role == "src":
        return src_ip
    if role == "dest":
        return dest_ip
    if est_interne(src_ip):
        return src_ip
    if est_interne(dest_ip):
        return dest_ip
    return dest_ip or src_ip
