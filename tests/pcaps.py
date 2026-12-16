#!/usr/bin/env python3
"""Pcaps synthétiques, un par scénario d'attaque, plus un trafic normal (faux positifs).

    python3 tests/pcaps.py /tmp/pcaps          # écrit les fichiers et la liste des sid attendus
    sudo tcpreplay -i dummy0 /tmp/pcaps/rdp_internet.pcap   # rejeu en direct (démonstration)

Adresses : 192.168.1.0/24 = cabinet (HOME_NET) ; 198.51.100.0/24 et 203.0.113.0/24 =
adresses de documentation (RFC 5737), jamais routées sur Internet. Rien n'est envoyé :
les fichiers sont seulement écrits sur le disque.
Utilisé par tests/test_regles_suricata.py et réutilisable par scripts/simuler-attaques.sh.
"""
import struct
import sys
import time
from pathlib import Path

from scapy.all import ICMP, IP, TCP, UDP, DNS, DNSQR, Ether, Raw, wrpcap  # noqa: F401

CABINET_SERVEUR, POSTE, POSTE2, MODALITE, PACS = (
    "192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.40", "192.168.1.41")
INTERNET_A, INTERNET_B = "198.51.100.7", "203.0.113.80"


def ETH():
    # Adresses MAC fixes (administrées localement) : scapy n'a pas à les chercher sur le réseau.
    return Ether(src="02:00:00:00:00:02", dst="02:00:00:00:00:01")


class Horloge:
    """Horodatages croissants : les seuils de Suricata (n paquets en t secondes) en dépendent."""

    def __init__(self, debut=None, pas=0.01):
        self.t, self.pas = debut or time.time(), pas

    def __call__(self, paquet):
        paquet.time = self.t
        self.t += self.pas
        return paquet


def syn(h, src, dst, dport, sport=40000):
    return h(ETH() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=1000))


def session(h, src, dst, sport, dport, client=(), serveur=()):
    """Connexion TCP complète (poignée de main, données, accusés) : nécessaire pour les règles
    qui inspectent le contenu (flow:established)."""
    c, s = 1000, 50000
    p = [h(ETH() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S", seq=c)),
         h(ETH() / IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="SA", seq=s,
                                               ack=c + 1)),
         h(ETH() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A", seq=c + 1,
                                               ack=s + 1))]
    c, s = c + 1, s + 1
    for i in range(max(len(client), len(serveur))):
        if i < len(client):
            p.append(h(ETH() / IP(src=src, dst=dst) /
                       TCP(sport=sport, dport=dport, flags="PA", seq=c, ack=s) / client[i]))
            c += len(client[i])
            p.append(h(ETH() / IP(src=dst, dst=src) /
                       TCP(sport=dport, dport=sport, flags="A", seq=s, ack=c)))
        if i < len(serveur):
            p.append(h(ETH() / IP(src=dst, dst=src) /
                       TCP(sport=dport, dport=sport, flags="PA", seq=s, ack=c) / serveur[i]))
            s += len(serveur[i])
            p.append(h(ETH() / IP(src=src, dst=dst) /
                       TCP(sport=sport, dport=dport, flags="A", seq=c, ack=s)))
    p += [h(ETH() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="FA", seq=c,
                                                 ack=s)),
          h(ETH() / IP(src=dst, dst=src) / TCP(sport=dport, dport=sport, flags="FA", seq=s,
                                                 ack=c + 1)),
          h(ETH() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="A",
                                                 seq=c + 1, ack=s + 1))]
    return p


def netbios(smb):
    return struct.pack(">I", len(smb)) + smb


SMB1_NEGOCIATION_REPONSE = netbios(b"\xffSMB\x72" + b"\x00" * 27 + b"\x11\x05\x00" + b"\x00" * 34)
SMB2_NEGOCIATION = netbios(b"\xfeSMB" + b"\x40\x00" + b"\x00" * 58 + b"\x24\x00" + b"\x00" * 34)
SMB2_REPONSE = netbios(b"\xfeSMB" + b"\x40\x00" + b"\x00" * 58 + b"\x41\x00" + b"\x00" * 62)


def association_dicom(appele=b"PACS-RADIOLOGIE", appelant=b"CABINET-PANO"):
    """A-ASSOCIATE-RQ DICOM minimal (PS3.8 §9.3.2) avec le contexte d'application standard."""
    contexte = b"1.2.840.10008.3.1.1.1"
    item_contexte = b"\x10\x00" + struct.pack(">H", len(contexte)) + contexte
    corps = (b"\x00\x01" + b"\x00\x00" + appele.ljust(16) + appelant.ljust(16) + b"\x00" * 32
             + item_contexte)
    return b"\x01\x00" + struct.pack(">I", len(corps)) + corps


def message_hl7():
    hl7 = ("MSH|^~\\&|LOGICIEL_CABINET|CABINET|LABO|EXTERNE|20261216101500||ORU^R01|0001|P|2.5\r"
           "PID|1||000123^^^CABINET||FICTIF^PATIENT||19800101|F\r"
           "OBX|1|NM|GLU^Glycemie||0.95|g/L|||||F\r")
    return b"\x0b" + hl7.encode() + b"\x1c\x0d"


# --------------------------------------------------------------------------- scénarios
def _smb_internet(h):
    return [syn(h, INTERNET_A, CABINET_SERVEUR, 445)]


def _smb_balayage(h):
    return [syn(h, POSTE2, f"192.168.1.{100 + i}", 445, 41000 + i) for i in range(15)]


def _smbv1_actif(h):
    return session(h, POSTE, CABINET_SERVEUR, 42000, 445, client=[SMB2_NEGOCIATION],
                   serveur=[SMB1_NEGOCIATION_REPONSE])


def _rdp_internet(h):
    return [syn(h, INTERNET_A, POSTE, 3389)]


def _rdp_force_brute(h):
    return [syn(h, INTERNET_A, POSTE, 3389, 43000 + i) for i in range(12)]


def _rdp_interne(h):
    return [syn(h, POSTE2, POSTE, 3389)]


def _ssh_internet(h):
    return [syn(h, INTERNET_A, CABINET_SERVEUR, 22)]


def _dicom_sortant(h):
    return [syn(h, MODALITE, INTERNET_B, 104)]


def _dicom_port_inhabituel(h):
    return session(h, MODALITE, INTERNET_B, 44000, 8443, client=[association_dicom()])


def _pacs_expose(h):
    return [syn(h, INTERNET_A, PACS, 11112)]


def _hl7_sortant(h):
    return session(h, CABINET_SERVEUR, INTERNET_B, 45000, 2575, client=[message_hl7()])


def _balayage_ports(h):
    cibles = [f"192.168.1.{i}" for i in (10, 20, 40)]
    return [syn(h, "192.168.1.66", ip, port, 46000 + n)
            for n, (ip, port) in enumerate((ip, p) for ip in cibles for p in range(1000, 1020))]


def _trafic_normal(h):
    """Une matinée ordinaire : rien de tout cela ne doit déclencher d'alerte."""
    p = []
    p += session(h, POSTE, "93.184.216.34", 47000, 443, client=[b"\x16\x03\x01" + b"x" * 200],
                 serveur=[b"\x16\x03\x03" + b"y" * 1200])
    p += session(h, POSTE, CABINET_SERVEUR, 47001, 445, client=[SMB2_NEGOCIATION],
                 serveur=[SMB2_REPONSE])
    p += session(h, MODALITE, PACS, 47002, 104, client=[association_dicom()])    # interne
    p += session(h, CABINET_SERVEUR, "192.168.1.42", 47003, 2575, client=[message_hl7()])
    p.append(h(ETH() / IP(src=POSTE, dst="192.168.1.1") / UDP(sport=53000, dport=53) /
               DNS(rd=1, qd=DNSQR(qname="www.cnss.ma"))))
    p += [syn(h, POSTE, CABINET_SERVEUR, 445, 48000 + i) for i in range(3)]   # reconnexions
    return p


SCENARIOS = {
    # nom : (fabrique de paquets, sid attendus)
    "smb_internet": (_smb_internet, {1000010}),
    "smb_balayage": (_smb_balayage, {1000011}),
    "smbv1_actif": (_smbv1_actif, {1000012}),
    "rdp_internet": (_rdp_internet, {1000013}),
    "rdp_force_brute": (_rdp_force_brute, {1000013, 1000014}),
    "rdp_interne": (_rdp_interne, {1000015}),
    "ssh_internet": (_ssh_internet, {1000016}),
    "dicom_sortant": (_dicom_sortant, {1000017}),
    "dicom_port_inhabituel": (_dicom_port_inhabituel, {1000018}),
    "pacs_expose": (_pacs_expose, {1000019}),
    "hl7_sortant": (_hl7_sortant, {1000020}),
    "balayage_ports": (_balayage_ports, {1000022}),
    "trafic_normal": (_trafic_normal, set()),
}


def ecrire_volume(chemin, octets=105 * 1024 * 1024):
    """Connexion sortante de plus de 100 Mo (règle 1000021), écrite directement en octets :
    scapy mettrait plusieurs minutes pour 75 000 paquets. Les sommes de contrôle ne sont pas
    recalculées : lire avec « suricata -k none »."""
    h = Horloge(pas=0.0001)
    src, dst, sp, dp = POSTE, INTERNET_B, 49000, 443
    debut = session(h, src, dst, sp, dp)[:3]
    charge = 1448
    modele = bytes(ETH() / IP(src=src, dst=dst) / TCP(sport=sp, dport=dp, flags="PA", seq=0,
                                                       ack=50001) / (b"\x17" * charge))
    accuse = bytes(ETH() / IP(src=dst, dst=src) / TCP(sport=dp, dport=sp, flags="A",
                                                       seq=50001, ack=0))
    off_seq, off_ack = 14 + 20 + 4, 14 + 20 + 8
    wrpcap(str(chemin), debut)
    with open(chemin, "ab") as f:
        seq = 1001
        t = h.t
        for i in range(octets // charge + 1):
            pkt = bytearray(modele)
            struct.pack_into(">I", pkt, off_seq, seq & 0xFFFFFFFF)
            seq += charge
            t += 0.0001
            f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(pkt), len(pkt)) + pkt)
            if i % 16 == 15:
                a = bytearray(accuse)
                struct.pack_into(">I", a, off_ack, seq & 0xFFFFFFFF)
                f.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(a), len(a)) + a)
    return {1000021}


def ecrire(dossier, avec_volume=False):
    dossier = Path(dossier)
    dossier.mkdir(parents=True, exist_ok=True)
    attendus = {}
    for nom, (fabrique, sids) in SCENARIOS.items():
        wrpcap(str(dossier / f"{nom}.pcap"), fabrique(Horloge()))
        attendus[nom] = sids
    if avec_volume:
        attendus["volume_sortant"] = ecrire_volume(dossier / "volume_sortant.pcap")
    return attendus


if __name__ == "__main__":
    sortie = sys.argv[1] if len(sys.argv) > 1 else "pcaps"
    for nom, sids in ecrire(sortie, avec_volume="--volume" in sys.argv).items():
        print(f"{nom:24s} attendus : {sorted(sids) or 'aucune alerte'}")
