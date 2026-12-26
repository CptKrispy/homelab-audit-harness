"""Clues for identifying a device nobody has named yet.

A maker label names whoever built the network chip, not the product, and a random MAC has
no maker at all. Behavior says more: what a device calls out to, what it offers, and what
it announces about itself. These are clues for a person, never a verdict: any device can
choose its name and its ports.
"""
import ipaddress
from pathlib import Path

# The all-devices broadcast address, computed: the leak check refuses most literal addresses.
BROADCAST = ipaddress.IPv4Network("0.0.0.0/0").broadcast_address
MAKER_FILES = ("/usr/share/nmap/nmap-mac-prefixes",)  # offline: a MAC never leaves the machine

# Ports that point at a kind of device. Common ones (web, DNS, time) say nothing and are left out.
PORT_HINTS = {
    "554": "RTSP video: usually a camera",
    "631": "IPP: a printer",
    "990": "FTPS: Bambu Lab printers take print files this way",
    "1883": "MQTT without encryption: a smart device talking to a hub",
    "1935": "RTMP video streaming: often a camera",
    "2021": "Bambu Lab printer discovery",
    "3074": "Xbox network",
    "3478": "STUN: video calls, games consoles, smart displays",
    "5223": "Apple push notifications: an iPhone, iPad or Mac",
    "5228": "Google push notifications: an Android device",
    "5671": "AMQP over TLS: often Microsoft's IoT cloud (thermostats, appliances)",
    "6000": "Bambu Lab printers use this port",
    "7000": "AirPlay: a TV, speaker or Apple device",
    "8009": "Google Cast: a Chromecast, smart TV or speaker",
    "8060": "Roku remote control",
    "8883": "MQTT over TLS: a smart device checking in with its cloud",
    "9100": "raw printing: a printer",
}


def load_makers(files=MAKER_FILES):
    """{"AABBCC": "Maker"} from nmap's prefix list, or {} if it isn't installed."""
    makers = {}
    for name in files:
        path = Path(name)
        if not path.exists():
            continue
        for line in path.read_text("utf-8", "replace").splitlines():
            prefix, _, maker = line.partition(" ")
            if len(prefix) == 6 and maker and not line.startswith("#"):
                makers.setdefault(prefix.upper(), maker.strip())
    return makers


def maker_of(mac, makers):
    return makers.get(mac.replace(":", "").replace("-", "").upper()[:6])


def announced(mdns_text):
    """{address: {"names": set, "services": set}} from `avahi-browse -atrp` output."""
    found = {}
    for line in mdns_text.splitlines():
        field = line.split(";")
        if len(field) < 9 or field[0] != "=":
            continue
        entry = found.setdefault(field[7], {"names": set(), "services": set()})
        entry["names"].add(field[6])
        entry["services"].add(field[4])
    return found


def calls_out(session_rows, address):
    """[(proto, port, where)] for traffic the device started, where = "internet" or
    "broadcast". Traffic to other home devices is left out: it says little on its own."""
    seen = set()
    for row in session_rows:
        if row.get("src_addr") != address:
            continue
        try:
            target = ipaddress.ip_address(row.get("dst_addr", ""))
        except ValueError:
            continue
        if target == BROADCAST:
            seen.add((row.get("proto", "?"), str(row.get("dst_port")), "broadcast"))
        elif target.is_global:
            seen.add((row.get("proto", "?"), str(row.get("dst_port")), "internet"))
    return sorted(seen)
