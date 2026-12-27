#!/usr/bin/env python3
"""Collect one read-only audit run. See README.md.

    python3 collect.py                      hosts, firewall and tailnet (no scanning)
    python3 collect.py --scan               the same, plus nmap, ssh-audit and testssl
    python3 collect.py --only opnsense      one source; repeat --only for more
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

from audit import reach, scan, secretscan, sources
from audit.progress import ticking
from audit.record import Run, sha256

HERE = Path(__file__).resolve().parent
INVENTORY = "~/.config/homelab-audit/inventory.toml"
SOURCES = ("hosts", "opnsense", "tailscale")
VERSION_COMMANDS = {"ssh": ["ssh", "-V"], "nmap": ["nmap", "--version"],
                    "ssh-audit": ["ssh-audit", "--help"], "testssl": ["testssl", "--version"]}


def output_of(argv, cwd=None):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=30, cwd=cwd,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return done.stdout + done.stderr


def tool_version(argv):
    match = re.search(r"\d+\.\d+[\w.]*", re.sub(r"\x1b\[[\d;]*m", "", output_of(argv)))
    return match.group() if match else None


def describe_harness():
    commit = output_of(["git", "rev-parse", "HEAD"], HERE).strip()
    return {"commit": commit or None,
            "uncommitted_changes": bool(output_of(["git", "status", "--porcelain"], HERE).strip()),
            "collector_sha256": sha256(sources.COLLECTOR.read_bytes()),
            "python": sys.version.split()[0]}


def record_vantage(run, inventory):
    """Results depend on where this machine sits, so record the route to every subnet."""
    run.command("vantage", "local", ["ip", "-json", "address"], "vantage/addresses.json")
    for subnet in scan.parse_networks(inventory.get("scan", {}).get("subnets", [])):
        first = str(next(subnet.hosts()))
        run.command("vantage", "local", ["ip", "-json", "route", "get", first],
                    f"vantage/route-{first}.json")
    if shutil.which("avahi-browse"):
        # Names devices announce on the local network: one multicast question, the same one
        # phones and laptops ask all the time. A clue for identifying devices, never proof.
        run.command("vantage", "local", ["avahi-browse", "--all", "--terminate", "--resolve",
                                         "--parsable"], "vantage/mdns.txt", 30)
    if shutil.which("tailscale"):
        run.command("vantage", "local", ["tailscale", "status", "--json"],
                    "vantage/tailscale-status.json")


def attempt(run, source, target, action, *args):
    """Run one source. If it breaks, record that and carry on with the others."""
    try:
        with ticking(target):
            return action(run, *args)
    except Exception as problem:  # a broken source must show up in the manifest
        run.add(source, target, action.__name__, None, ok=False,
                error=f"{type(problem).__name__}: {problem}")
        return None


def reach_host(run, host, paths, addresses):
    """Connection tests to every TCP port the host just reported listening."""
    from findings import Folder, listeners  # the same parsing the findings use
    ports = {port: program for _, protocol, _, port, program in listeners(Folder(run.folder), host)
             if protocol == "tcp"}
    reach.test_host(run, host, ports, paths, addresses)


def known_secrets(inventory):
    """The harness's own credentials, so the secret check can look for them exactly."""
    found = []
    for section in ("opnsense", "tailscale"):
        if section in inventory:
            found += sources.read_credentials(inventory[section]["credentials"])
    return [value.encode() for value in found]


def collect(inventory, only=SOURCES, do_scan=False, name=None):
    secrets = known_secrets(inventory)  # first: without these the check would be weaker
    run = Run(Path(inventory["runs"]).expanduser(), name)
    print(f"collecting into {run.folder}")
    run.manifest["harness"] = describe_harness()
    run.manifest["tools"] = {tool: tool_version(argv) for tool, argv in VERSION_COMMANDS.items()}
    run.manifest["scope"] = {"sources": list(only), "scan": do_scan}
    record_vantage(run, inventory)

    if "hosts" in only:
        for host in inventory.get("linux_hosts", []):
            print(f"host: {host['name']} (a few minutes, most of it Lynis)")
            if host["method"] == "sudo" and not sources.INSTALLED.exists():
                # Ask now, so the prompt is not mixed up with the progress line.
                subprocess.run(["sudo", "-v"])
            attempt(run, "host", host["name"], sources.linux_host, host)
    paths = inventory.get("reach", {}).get("paths", [])
    if "hosts" in only and paths:
        print("reachability (connection tests to your own servers)")
        vantage = run.folder / "vantage/addresses.json"
        addresses = json.loads(vantage.read_text() or "[]") if vantage.exists() else []
        for host in inventory.get("linux_hosts", []):
            mine = [p for p in paths if p["host"] == host["name"]]
            if mine:
                attempt(run, "reach", host["name"], reach_host, host["name"], mine, addresses)
    devices = []
    if "tailscale" in only and "tailscale" in inventory:
        print("tailnet")
        devices = attempt(run, "tailscale", "tailnet", sources.tailscale,
                          inventory["tailscale"]) or []
    arp_rows = []
    if "opnsense" in only and "opnsense" in inventory:
        print("firewall")
        arp_rows = attempt(run, "opnsense", inventory["opnsense"]["name"], sources.opnsense,
                           inventory["opnsense"], sources.tailnet_names(devices)) or []
    if do_scan:
        print("network scan (slow)")
        attempt(run, "scan", "network", scan.network, arp_rows, inventory["scan"])

    status = run.finish(secretscan.scan_folder(run.folder, secrets), secrets)
    return run, status


def main():
    parser = argparse.ArgumentParser(description="Collect one read-only audit run.")
    parser.add_argument("--inventory", default=INVENTORY)
    parser.add_argument("--only", action="append", choices=SOURCES)
    parser.add_argument("--scan", action="store_true", help="also scan the network with nmap")
    options = parser.parse_args()
    if options.scan and options.only and "opnsense" not in options.only:
        parser.error("--scan needs opnsense, which supplies the list of devices")

    with open(Path(options.inventory).expanduser(), "rb") as handle:
        inventory = tomllib.load(handle)
    try:
        run, status = collect(inventory, options.only or SOURCES, options.scan)
    except KeyboardInterrupt:
        print("\nstopped. The unfinished folder ends in .partial and can be deleted.")
        return 130

    print(f"\n{status}: {run.folder}")
    for item in run.manifest["items"]:
        if not item["ok"]:
            # json.dumps escapes control characters, so nothing here can drive the terminal.
            print(f"  failed #{item['id']} {item['source']} {json.dumps(item['target'])}: "
                  f"exit {item['exit']} {json.dumps(item.get('error', ''))}")
    for hit in run.manifest["secret_check"]:
        print(f"  possible secret: {hit['file']} line {hit['line']} ({hit['rule']})")
    return {"complete": 0, "incomplete": 1, "quarantined": 3}[status]


if __name__ == "__main__":
    sys.exit(main())
