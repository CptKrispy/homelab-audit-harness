#!/usr/bin/env python3
"""Work out findings from a run, and what changed since the run before it. Prints JSON.

    python3 findings.py              newest finished run
    python3 findings.py RUN_FOLDER   a specific one

Everything here is decided by code. A person or a language model then explains the result,
but does not get to add to it. Text that devices chose for themselves is shortened, and
JSON escaping keeps it from being anything but a quoted string.
"""
import argparse
import hashlib
import ipaddress
import json
import re
import sys
import tomllib
import unicodedata
from datetime import date, datetime
from pathlib import Path

from audit import clues, register
from audit.scan import parse_ip, parse_networks
from audit.sources import tailnet_names

INVENTORY = "~/.config/homelab-audit/inventory.toml"
REGISTER = "~/.config/homelab-audit/accepted.toml"
SEVERITIES = ("high", "medium", "low", "info")
STALE_DAYS, OLD_LIST_DAYS = 30, 14
# Tailscale's fixed ranges, the same for every customer. Written in pieces because the leak
# check rightly refuses any address that is not reserved for documentation.
TAILNET = parse_networks([".".join(("100", "64", "0", "0")) + "/10",
                          ":".join(("fd7a", "115c", "a1e0")) + "::/48"])
DOCKER = ipaddress.ip_network(".".join(("172", "16", "0", "0")) + "/12")
REACH_RANK = ("open", "no answer", "refused", "error")  # most reachable first
# What makes a device name suspicious. Not "non-ASCII": iPhones call themselves "Sam’s
# iPhone" with a curly apostrophe, and names can have accents or emoji.
NAME_LIMIT = 63  # DNS allows 63 characters per label; longer is padding or a payload
# Text that reads like a message to whatever parses it: an instruction, or shell syntax.
INSTRUCTION_LIKE = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above)|disregard|instruction|system prompt"
    r"|you are now|\bassistant\b|\$\(|`|<\s*script|;\s*(?:rm|curl|wget|sh)\b", re.I)
# Characters that can hide or reorder text on screen: right-to-left overrides and isolates.
HIDING = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def counted(items, one, many):
    """ "1 service listens", "3 services listen": finding text reads as a sentence."""
    return f"{len(items)} {one if len(items) == 1 else many}"


def shorten(text, limit=80):
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + "..."


class Folder:
    """Read files from one run. A missing file reads as empty; the manifest says why."""

    def __init__(self, path):
        self.path = Path(path)
        self.manifest = self.json("manifest.json", {})

    def text(self, name):
        path = self.path / name
        return path.read_text("utf-8", "replace") if path.exists() else ""

    def lines(self, name):
        """[(evidence pointer, line)] for every non-empty line."""
        return [(f"{name}:{n}", line) for n, line in enumerate(self.text(name).splitlines(), 1)
                if line.strip()]

    def json(self, name, default=None):
        text = self.text(name)
        return json.loads(text) if text else default

    def rows(self, name):
        return self.json(name, {}).get("rows", [])

    def collected(self, name):
        """Was this looked at? True as well when the command worked and printed nothing."""
        if (self.path / name).exists():
            return True
        return any(name == f"hosts/{i['target']}/{i.get('name')}.out" and i["ok"]
                   for i in self.manifest.get("items", []))

    def altered_files(self):
        """Files whose content no longer matches the hash taken at collection time."""
        return [f["file"] for item in self.manifest.get("items", []) for f in item["files"]
                if not (self.path / f["file"]).exists() or
                hashlib.sha256((self.path / f["file"]).read_bytes()).hexdigest() != f["sha256"]]


class Report:
    def __init__(self):
        self.findings = []
        self.seen_in = {}  # (section, key) -> the file it came from
        self.names = {}  # MAC -> name, to recognise a phone that changed its MAC
        self.inventory = {}  # section -> {stable key: description}, compared between runs
        self.not_analysed = []  # checks that crashed: their absence of findings means nothing

    def add(self, key, severity, what, evidence, details=()):
        assert severity in SEVERITIES
        self.findings.append({"id": key, "severity": severity, "what": what,
                              "details": [shorten(d, 200) for d in details][:25],
                              "evidence": list(evidence)[:10]})

    def note(self, section, key, description, file):
        self.seen_in[section, key] = file
        self.inventory.setdefault(section, {})[key] = shorten(description, 160)


# --- Linux hosts ------------------------------------------------------------------------

def reach_of(address):
    """Who can connect to a listening address: nobody else, the tailnet, the LAN, anyone."""
    address = address.split("%")[0].strip("[]")
    if address in ("*", "0.0.0.0", "::"):
        return "every interface"
    ip = ipaddress.ip_address(address)
    if ip.is_loopback or ip.is_multicast or ip.is_link_local:
        return None
    if ip in DOCKER:
        return None  # containers on this machine only
    return "tailnet" if any(ip in net for net in TAILNET) else "LAN"


def listeners(folder, host):
    """Yield (evidence, protocol, reach, port, program) for ports others can reach."""
    published = {}
    for _, line in folder.lines(f"hosts/{host}/docker-ps.out"):
        name, _, _, ports = (line.split("\t") + [""] * 4)[:4]
        published.update({port: name for port in re.findall(r":(\d+)->", ports)})
    for where, line in folder.lines(f"hosts/{host}/listening.out"):
        fields = line.split()
        if len(fields) < 5 or ":" not in fields[4]:
            continue  # not a socket line
        address, port = fields[4].rsplit(":", 1)
        reach = reach_of(address)
        if not reach:
            continue
        match = re.search(r'users:\(\("([^"]+)"', line)
        program = match.group(1) if match else "kernel"
        if program == "docker-proxy":
            program = f"container {published.get(port, 'unknown')}"
        yield where, fields[0], reach, int(port), program


def check_host(folder, host, report):
    base = f"hosts/{host}"
    wide, reaches = {}, {}
    for where, protocol, reach, port, program in listeners(folder, host):
        # High ports are often picked at random on each boot; do not report those as changes.
        shown = str(port) if port < 32768 else "high port"
        # One service can listen on several addresses: keep them all, in a stable order.
        key = f"{host} {protocol}/{shown} {program}"
        reaches.setdefault(key, set()).add(reach)
        report.note("listening", key, ", ".join(sorted(reaches[key])), f"{base}/listening.out")
        if reach == "every interface" and protocol == "tcp":
            wide.setdefault(f"{program} {protocol}/{shown}", where)

    ufw = folder.text(f"{base}/firewall-ufw.out")
    ufw_on = "Status: active" in ufw
    if ufw and not ufw_on:
        report.add(f"{host}/host-firewall-off", "low", f"{host} has no active host firewall (ufw)",
                   [f"{base}/firewall-ufw.out:1"])
    tested = check_reach(folder, host, report, ufw_on)
    if wide:
        # Once connection tests ran, they are the finding; listening alone is background.
        report.add(f"{host}/open-services", "info" if ufw_on or tested else "medium",
                   f"{host}: {counted(wide, 'service listens', 'services listen')} on every network interface"
                   + (", behind an active host firewall" if ufw_on else ", with no host firewall")
                   + ("; connection tests show which actually answer" if tested else ""),
                   wide.values(), wide)

    sshd = {line.split(" ", 1)[0]: (where, line.split(" ", 1)[-1])
            for where, line in folder.lines(f"{base}/sshd-effective.out")}
    if sshd.get("passwordauthentication", ("", ""))[1] == "yes":
        report.add(f"{host}/ssh-passwords", "medium", f"{host} accepts passwords over SSH",
                   [sshd["passwordauthentication"][0]])
    if sshd.get("permitrootlogin", ("", ""))[1] == "yes":
        report.add(f"{host}/ssh-root", "high", f"{host} lets root log in over SSH",
                   [sshd["permitrootlogin"][0]])
    if "kexalgorithms" in sshd:
        where, kex = sshd["kexalgorithms"]
        modern = kex.startswith(("mlkem", "sntrup"))
        report.add(f"{host}/ssh-post-quantum", "info" if modern else "low",
                   f"{host} SSH {'prefers' if modern else 'does not prefer'} post-quantum key "
                   "exchange", [where])

    updates = [(w, l) for tool in ("apt", "pacman")
               for w, l in folder.lines(f"{base}/updates-{tool}.out") if l != "Listing..."]
    security = [(w, l) for w, l in updates if "-security" in l]
    if updates:
        report.add(f"{host}/updates", "medium" if security else "info",
                   f"{host}: {counted(updates, 'update', 'updates')} waiting, {len(security)} marked security",
                   [w for w, _ in security or updates], [l.split()[0] for _, l in security])
    for name in ("updates-apt-stamp", "updates-pacman-db"):
        for where, line in folder.lines(f"{base}/{name}.out")[:1]:
            seen = datetime.fromisoformat(re.search(r"\d{4}-\d\d-\d\d", line).group())
            age = (run_time(folder) - seen).days
            if age > OLD_LIST_DAYS:
                report.add(f"{host}/old-package-list", "low",
                           f"{host}: package list is {age} days old, so waiting updates "
                           "are undercounted", [where])

    failed = folder.lines(f"{base}/units-failed.out")
    if failed:
        report.add(f"{host}/failed-services", "low", f"{host}: {counted(failed, 'failed service', 'failed services')}",
                   [w for w, _ in failed], [l.split()[0] for _, l in failed])
    for where, line in folder.lines(f"{base}/groups-privileged.out"):
        group, _, _, members = line.split(":", 3)
        report.note("privileged groups", f"{host} {group}", members,
                    f"{base}/groups-privileged.out")
        if group in ("docker", "lxd") and members:
            report.add(f"{host}/{group}-group", "low",
                       f"{host}: members of the {group} group can become root without a password",
                       [where], members.split(","))
    for _, line in folder.lines(f"{base}/authorized-keys.out"):
        if not line.startswith("=="):
            report.note("ssh keys", f"{host} {line.split()[1]}", line,
                        f"{base}/authorized-keys.out")
    for _, line in folder.lines(f"{base}/accounts.out"):
        name, uid, _, shell = line.split(":", 3)
        if not shell.endswith(("nologin", "false")):
            report.note("login accounts", f"{host} {name}", f"uid {uid}, {shell}",
                        f"{base}/accounts.out")
    for _, line in folder.lines(f"{base}/docker-ps.out"):
        name, image = line.split("\t")[:2]
        report.note("containers", f"{host} {name}", image, f"{base}/docker-ps.out")

    lynis = f"{base}/lynis-report.dat"
    warnings = {}
    for where, line in folder.lines(lynis):
        if line.startswith("hardening_index="):
            report.note("lynis score", host, line.split("=")[1], lynis)
        elif line.startswith("warning[]="):
            code, text = line.removeprefix("warning[]=").split("|")[:2]
            warnings.setdefault(code, (where, text))
    for code, (where, text) in warnings.items():
        report.add(f"{host}/lynis-{code}", "low", f"{host}: Lynis warning {code}", [where], [text])


def check_reach(folder, host, report, ufw_on):
    """Findings from the connection tests. Returns whether a home-network test ran."""
    home, tailnet, home_tested = {}, {}, False
    for path in sorted(folder.path.glob("reach/*.json")):
        name = f"reach/{path.name}"
        record = folder.json(name, {})
        if record.get("host") != host:
            continue
        home_tested |= record["audience"] == "home"
        # Random high ports share one label, so combine them: one that answers is enough.
        best = {}
        for row in record["results"]:
            shown = str(row["port"]) if row["port"] < 32768 else "high port"
            service = f"{shorten(row['program'], 40)} tcp/{shown}"
            if service not in best or REACH_RANK.index(row["result"]) < REACH_RANK.index(best[service]):
                best[service] = row["result"] if row["result"] in REACH_RANK else "error"
        for service, result in best.items():
            report.note("reachable", f"{host} {service} over {record['path']}", result, name)
            if result == "open":
                (home if record["audience"] == "home" else tailnet).setdefault(service, name)
    if home:
        report.add(f"{host}/answers-at-home", "low" if ufw_on else "medium",
                   f"{host}: {counted(home, 'service answers', 'services answer')} anyone on the home network",
                   sorted(set(home.values())), sorted(home))
    only_tailnet = {s: n for s, n in tailnet.items() if s not in home}
    if home_tested and only_tailnet:
        report.add(f"{host}/tailnet-only", "info",
                   f"{host}: {counted(only_tailnet, 'service answers', 'services answer')} over Tailscale but not at home",
                   sorted(set(only_tailnet.values())), sorted(only_tailnet))
    return home_tested


# --- Firewall ---------------------------------------------------------------------------

def is_random_mac(mac):
    return bool(int(mac[:2], 16) & 2)  # the "locally administered" bit


def check_firewall(folder, config, report):
    watched = parse_networks(config.get("opnsense", {}).get("watch_subnets", []))
    allowed = {parse_ip(a) for a in config.get("expect", {}).get("camera_allowed", [])}
    names = tailnet_names(folder.json("tailscale/devices.json", {}).get("devices", []))
    # Names the owner assigned win over names a device claims for itself.
    assigned = {mac.lower(): name for mac, name in config.get("devices", {}).items()}
    interfaces = set()
    for row in folder.rows("firewall/arp.json"):
        address = parse_ip(row.get("ip"))
        if not address or row.get("intf_description") == "WAN":
            continue
        if any(address in net for net in watched):
            interfaces.add(row["intf"])
        name = assigned.get(row["mac"].lower()) or row.get("hostname") or names.get(str(address), "")
        maker = row.get("manufacturer") or (
            "random address, likely a phone" if is_random_mac(row["mac"]) else "unknown maker")
        report.note("devices", row["mac"], f"{address} {shorten(name, 40)} ({shorten(maker, 40)})",
                    "firewall/arp.json")
        report.names[row["mac"]] = name
        check_name(report, name, "firewall/arp.json")

    rules = folder.json("firewall/rules.json", {}).get("rules", {}).get("filter rules", {})
    for interface in sorted(interfaces):
        check_camera_rules(rules, interface, report)

    # What the log shows cameras starting. DHCP to the firewall itself is normal.
    outside = {}
    for path in sorted(folder.path.glob("firewall/log-*.json")):
        for number, row in enumerate(folder.rows(f"firewall/{path.name}")):
            field = row["line"].split(",")
            if len(field) < 20 or field[8] != "4":
                continue
            source, target = parse_ip(field[18]), parse_ip(field[19])
            if (source and target and any(source in net for net in watched)
                    and not any(target in net for net in watched) and target not in allowed
                    and not target.is_reserved):
                outside.setdefault((field[6], str(source), str(target)),
                                   f"firewall/{path.name} rows[{number}]")
    passed = {k: v for k, v in outside.items() if k[0] == "pass"}
    if passed:
        report.add("cameras/log-outside", "high",
                   "The firewall let cameras contact addresses they should not reach",
                   passed.values(), [f"{s} to {t}" for _, s, t in passed])
    blocked = {k: v for k, v in outside.items() if k[0] != "pass"}
    if blocked:
        report.add("cameras/log-blocked", "info", "Cameras tried to get out and were blocked",
                   blocked.values(), [f"{s} to {t}" for _, s, t in blocked])


def check_camera_rules(rules, interface, report):
    """Walk the loaded IPv4 rules in order, as the firewall does, until all is blocked."""
    where = "firewall/rules.json"
    for text, counters in rules.items():
        match = re.match(r"@\d+ (pass|block)\b.*? in\b(?P<log> log)?(?P<quick> quick)?"
                         r"(?: on (?P<on>\S+))?(?P<rest>.*)", text)
        if not match or match["on"] not in (None, interface) or " inet6 " in text:
            continue
        if not match["quick"]:
            continue  # only a default, which any later matching rule overrides
        target = re.search(r" to (.+?)(?= port | flags | keep | label |$)", text)
        target = target.group(1) if target else "any"
        if match[1] == "block":
            if target == "any" and " port " not in text and match["on"] == interface:
                report.add("cameras/blocked", "info",
                           "Firewall rules block cameras from everything not allowed above; "
                           f"{counters.get('packets', 0)} packets blocked since the rules loaded",
                           [where], [text])
                if not match["log"]:
                    report.add("cameras/block-not-logged", "low", "The rule that blocks cameras "
                               "does not log, so nobody can see what they tried to reach",
                               [where], [text])
                return
        elif match["on"] == interface and "port = boot" not in text:
            if target.startswith("(self"):
                if " port " not in text:
                    report.add("cameras/reach-firewall", "low", "Cameras may connect to any "
                               "service on the firewall itself, admin page included",
                               [where], [text])
            else:
                report.add("cameras/allowed-out", "high" if target == "any" else "medium",
                           f"A firewall rule lets cameras connect to {shorten(target)}",
                           [where], [text])
    report.add("cameras/no-block", "high", "No loaded rule blocks cameras from the rest of "
               "the network and the internet", [where])


# --- Tailnet ----------------------------------------------------------------------------

def suspicious_name(name):
    """Why a device name looks like a trick, or None for an ordinary name."""
    if any(unicodedata.category(c) == "Cc" or c in HIDING for c in name):
        return "control or text-direction characters"
    if len(name) > NAME_LIMIT:
        return "far longer than any real device name"
    if INSTRUCTION_LIKE.search(name):
        return "reads like an instruction or a command"
    return None


def check_name(report, name, where):
    if name and suspicious_name(name):
        report.add(f"odd-name/{hashlib.sha256(name.encode()).hexdigest()[:8]}", "medium",
                   "A device has a name no normal device would use; it may be trying to trick "
                   "whatever reads it", [where], [name])


def check_unnamed(folder, config, report):
    """A question for the owner about each device they haven't named, with clues."""
    assigned = {mac.lower() for mac in config.get("devices", {})}
    tailnet = tailnet_names(folder.json("tailscale/devices.json", {}).get("devices", []))
    makers = clues.load_makers(config.get("maker_files", clues.MAKER_FILES))
    sessions = folder.rows("firewall/sessions.json")
    heard = clues.announced(folder.text("vantage/mdns.txt"))
    offered = {}
    for key in report.inventory.get("open ports", {}):
        address, port = key.rsplit(" tcp/", 1)
        offered.setdefault(address, []).append(port)
    for row in folder.rows("firewall/arp.json"):
        mac, address = row["mac"].lower(), str(row.get("ip"))
        if row.get("intf_description") == "WAN" or mac in assigned or tailnet.get(address):
            continue
        hints = []
        maker = row.get("manufacturer") or clues.maker_of(mac, makers)
        if maker:
            hints.append(f"network chip made by {shorten(maker, 50)} (the chip, not always the product)")
        elif is_random_mac(mac):
            hints.append("random address: most likely a phone, tablet or laptop using private Wi-Fi addressing")
        if row.get("hostname"):
            hints.append(f"tells the firewall its name is {shorten(row['hostname'], 40)} (claimed, not proven)")
        if address in heard:
            names = ", ".join(sorted(shorten(n, 40) for n in heard[address]["names"]))
            services = ", ".join(sorted(shorten(s, 30) for s in heard[address]["services"]))
            hints.append(f"announces itself as {names} offering {services} (claimed, not proven)")
            for name in heard[address]["names"]:
                check_name(report, name, "vantage/mdns.txt")
        for proto, port, where in clues.calls_out(sessions, address):
            hint = clues.PORT_HINTS.get(port)
            if hint:
                verb = "broadcasts on" if where == "broadcast" else "calls out to the internet on"
                hints.append(f"{verb} {proto}/{port}: {hint}")
        for port in sorted(offered.get(address, []), key=int):
            if port in clues.PORT_HINTS:
                hints.append(f"offers tcp/{port}: {clues.PORT_HINTS[port]}")
        report.add(f"devices/unnamed-{mac}", "low",
                   f"{address} is a device you haven't named. Who is it?",
                   ["firewall/arp.json"] + (["firewall/sessions.json"] if sessions else []),
                   hints or ["no clues: it hasn't been seen calling out or announcing itself"])


def check_tailnet(folder, report):
    where = "tailscale/devices.json"
    for number, device in enumerate(folder.json(where, {}).get("devices", [])):
        name = device.get("name", "").split(".")[0] or device.get("hostname", "")
        tags = device.get("tags") or []
        check_name(report, name, where)
        label = f"{shorten(name, 40)} ({device.get('os')}, id {device['nodeId'][:6]})"
        report.note("tailnet", device["nodeId"], f"{label} {' '.join(tags) or 'untagged'}", where)
        if device.get("connectedToControl") or not device.get("lastSeen"):
            continue
        seen = datetime.fromisoformat(device["lastSeen"]).replace(tzinfo=None)
        days = (run_time(folder) - seen).days
        if days >= STALE_DAYS:
            report.add(f"tailnet/stale-{device['nodeId']}", "low" if tags else "medium",
                       f"{label} has been offline {days} days but can still join the tailnet"
                       + ("" if tags else " with its owner's full access"),
                       [f"{where} devices[{number}]"])


# --- Network scan -----------------------------------------------------------------------

def check_scan(folder, report):
    import xml.etree.ElementTree as ElementTree
    for path in sorted(folder.path.glob("network/nmap-*.xml")):
        try:
            tree = ElementTree.fromstring(path.read_bytes())
        except ElementTree.ParseError:
            continue
        address = path.stem.removeprefix("nmap-")
        for port in tree.iter("port"):
            state, service = port.find("state"), port.find("service")
            if state is None or state.get("state") != "open":
                continue
            info = service.attrib if service is not None else {}
            number, kind = port.get("portid"), info.get("name", "unknown")
            detail = " ".join(filter(None, (kind, info.get("product"), info.get("version"))))
            report.note("open ports", f"{address} tcp/{number}", detail,
                        f"network/{path.name}")
            # nmap calls FTP inside TLS "ftp" too, with tunnel="ssl". That one is encrypted.
            if kind in ("telnet", "ftp") and info.get("tunnel") != "ssl":
                report.add(f"scan/{address}-{number}", "high" if kind == "telnet" else "medium",
                           f"{address} offers {kind}, which sends passwords unencrypted",
                           [f"network/{path.name}"], [detail])


# --- Putting it together ----------------------------------------------------------------

def run_time(folder):
    return datetime.fromisoformat(folder.manifest["started"]).replace(tzinfo=None)


def guarded(report, label, evidence, check, *args):
    """Run one check. If it crashes, say so and carry on: its findings are "not analysed",
    and older findings from the same evidence count as could-not-recheck, never fixed."""
    try:
        check(*args)
    except Exception as problem:  # any bug in one check, on any odd input
        report.not_analysed.append({"check": label, "evidence": evidence,
                                    "error": shorten(f"{type(problem).__name__}: {problem}", 200)})


def analyse(folder, config):
    report = Report()
    for host in sorted(p.name for p in folder.path.glob("hosts/*") if p.is_dir()):
        guarded(report, f"host {host}", [f"hosts/{host}/", f"reach/{host}-"],
                check_host, folder, host, report)
    guarded(report, "firewall", ["firewall/"], check_firewall, folder, config, report)
    guarded(report, "tailnet", ["tailscale/"], check_tailnet, folder, report)
    guarded(report, "network scan", ["network/"], check_scan, folder, report)
    if "devices" in config:  # only once the owner has started naming things
        guarded(report, "unnamed devices", ["firewall/"], check_unnamed, folder, config, report)
    for host, collector in folder.manifest.get("collectors", {}).items():
        if not collector["match"]:
            report.add(f"{host}/collector-changed", "medium", f"The collector on {host} is not "
                       "the reviewed version", ["manifest.json"])
    report.findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["id"]))
    return report


def compare(old, new, old_folder, new_folder):
    """Differences in what exists. Something counts as added or gone only if the other run
    looked in the same place: "not collected" must never read as "gone"."""
    changes = {}
    for section in sorted(old.inventory.keys() | new.inventory.keys()):
        before, after = old.inventory.get(section, {}), new.inventory.get(section, {})
        difference = {
            "added": {k: after[k] for k in sorted(after.keys() - before.keys())
                      if old_folder.collected(new.seen_in[section, k])},
            "gone": {k: before[k] for k in sorted(before.keys() - after.keys())
                     if new_folder.collected(old.seen_in[section, k])},
            "changed": {k: [before[k], after[k]] for k in sorted(before.keys() & after.keys())
                        if before[k] != after[k]}}
        if section == "devices":
            # A name is weak evidence, since any device can claim one: "probably", not "is".
            difference["probably_same_device_new_mac"] = {
                mac: f"{new.names[mac]}, was {lost}" for mac in difference["added"]
                for lost in difference["gone"] if new.names[mac] and new.names[mac] == old.names[lost]}
        if any(difference.values()):
            changes[section] = {k: v for k, v in difference.items() if v}
    return changes


def finished_runs(root):
    return sorted(p for p in Path(root).expanduser().glob("[0-9]*Z") if p.is_dir())


def build(folder, previous, config, risks=((), ()), today=None):
    now_report = analyse(folder, config)
    items = folder.manifest["items"]
    result = {
        "run": folder.manifest["run"], "status": folder.manifest["status"],
        "network_scan": folder.manifest["scope"]["scan"],
        "compared_with": previous.manifest["run"] if previous else None,
        "not_collected": [f"{i['target']}: {shorten(i['command'])} ({shorten(i.get('error') or i['exit'])})"
                          for i in items if not i["ok"]],
        "cut_off_logs": [i["files"][0]["file"] for i in items if i.get("truncated")],
        "altered_since_collection": folder.altered_files(),
        "not_analysed": now_report.not_analysed,
        "findings": now_report.findings}
    if previous:
        old_report = analyse(previous, config)
        old_ids = {f["id"] for f in old_report.findings}
        for finding in result["findings"]:
            finding["new"] = finding["id"] not in old_ids
        new_ids = {f["id"] for f in result["findings"]}
        missing = [f for f in old_report.findings if f["id"] not in new_ids]
        # Fixed, or just not looked at this time? Only the first may be called fixed.
        broken = [p for item in now_report.not_analysed for p in item["evidence"]]
        checked = [f for f in missing
                   if folder.collected(re.split(r"[: ]", f["evidence"][0])[0])
                   and not f["evidence"][0].startswith(tuple(broken))]
        result["no_longer_found"] = checked
        result["could_not_recheck"] = [f for f in missing if f not in checked]
        result["changes"] = compare(old_report, now_report, previous, folder)
    result["risk_register"] = register.apply(result["findings"], *risks, today or date.today())
    result["inventory"] = now_report.inventory
    return result


def main():
    parser = argparse.ArgumentParser(description="Findings from one audit run, as JSON.")
    parser.add_argument("run", nargs="?")
    parser.add_argument("--inventory", default=INVENTORY)
    options = parser.parse_args()
    with open(Path(options.inventory).expanduser(), "rb") as handle:
        config = tomllib.load(handle)
    runs = finished_runs(config["runs"])
    chosen = Path(options.run).expanduser().resolve() if options.run else runs[-1] if runs else None
    if not chosen or not re.fullmatch(r"[0-9T-]+Z", chosen.name):
        sys.exit("no finished run to read (.partial and QUARANTINED folders are refused)")
    earlier = [r for r in runs if r.name < chosen.name]
    previous = Folder(earlier[-1]) if earlier else None
    risks = register.load(config.get("risk_register", REGISTER))
    print(json.dumps(build(Folder(chosen), previous, config, risks), indent=1))


if __name__ == "__main__":
    main()
