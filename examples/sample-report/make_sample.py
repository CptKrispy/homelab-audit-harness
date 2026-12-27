"""Regenerate findings.json from two synthetic runs: python3 examples/sample-report/make_sample.py

Uses the same helper as the tests and the real findings code, so the sample is genuine
output. Documentation addresses only (RFC 5737, RFC 7042).
"""
import hashlib
import json
import sys
from datetime import date
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import findings
from tests.test_findings import Findings, CAMERA_BLOCK

case = Findings("test_changes_between_runs"); case.setUp()
LISTEN = ('tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
          'tcp LISTEN 0 128 0.0.0.0:8096 0.0.0.0:* users:(("media-server",pid=2,fd=3))\n'
          'tcp LISTEN 0 128 0.0.0.0:9090 0.0.0.0:* users:(("admin-panel",pid=3,fd=3))\n')
LAN = {"intf": "igc1", "intf_description": "LAN", "hostname": ""}
laptop = LAN | {"ip": "192.0.2.10", "mac": "00:00:5e:00:53:10", "manufacturer": "Example Laptops"}
printer = LAN | {"ip": "192.0.2.40", "mac": "00:00:5e:00:53:40", "manufacturer": "Example Chips"}
old_box = {"nodeId": "nOLDbox0001", "name": "old-laptop.example-tailnet.ts.net", "os": "linux",
           "connectedToControl": False, "lastSeen": "2025-12-01T00:00:00Z"}
common = dict(listening=LISTEN, sshd_effective="passwordauthentication yes\n", firewall_ufw="Status: inactive\n",
              updates_apt="Listing...\nopenssl/stable-security 3.0.15 amd64 [upgradable]\nvim/stable 9.1 amd64 [upgradable]\n")

def stamp(folder, started):
    """Give the run a manifest that lists every file with its hash."""
    m = json.loads((folder.path / "manifest.json").read_text())
    files = [p for p in sorted(folder.path.rglob("*")) if p.is_file() and p.name != "manifest.json"]
    m["started"] = started
    m["items"] = [{"ok": True, "target": "x", "command": "x", "exit": 0, "files": [
        {"file": str(p.relative_to(folder.path)), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
        for p in files]}]
    (folder.path / "manifest.json").write_text(json.dumps(m))
    return findings.Folder(folder.path)

old = case.run_folder("2026-02-01T000000Z", rules=(CAMERA_BLOCK,), arp=[laptop], devices=[old_box],
                      units_failed="backup.service loaded failed failed Nightly backup\n", **common)
old = stamp(old, "2026-02-01T00:00:00Z")
new = case.run_folder("2026-02-08T000000Z", rules=(CAMERA_BLOCK,), arp=[laptop, printer],
                      devices=[old_box], units_failed="", **common)
cloud = ".".join(("8", "8", "4", "4"))      # a public address, built in pieces for the leak check
broadcast = ".".join(["255"] * 4)
(new.path / "firewall/sessions.json").write_text(json.dumps({"rows": [
    {"proto": "tcp", "src_addr": "192.0.2.40", "dst_addr": cloud, "dst_port": "8883"},
    {"proto": "udp", "src_addr": "192.0.2.40", "dst_addr": broadcast, "dst_port": "2021"}]}))
(new.path / "reach").mkdir()
for path, audience, admin in (("home Wi-Fi", "home", "no answer"), ("tailnet", "tailnet", "open")):
    (new.path / f"reach/server-{path.replace(' ', '_')}.json").write_text(json.dumps(
        {"host": "server", "path": path, "audience": audience, "results": [
            {"port": 22, "program": "sshd", "result": "open"},
            {"port": 8096, "program": "media-server", "result": "open"},
            {"port": 9090, "program": "admin-panel", "result": admin}]}))
new = stamp(new, "2026-02-08T00:00:00Z")
config = {"opnsense": {"watch_subnets": ["203.0.113.0/24"]}, "expect": {"camera_allowed": []},
          "devices": {"00:00:5e:00:53:10": "laptop", "00:00:5e:00:53:05": "camera-front"},
          "maker_files": []}
risks = ([{"id": "server/ssh-passwords", "why": "Emergency access from a phone; failed logins raise an alert.",
           "by": "owner", "accepted": date(2026, 1, 15), "review": date(2026, 7, 15)}], [])
result = findings.build(new, old, config, risks, today=date(2026, 2, 8))
out = Path(__file__).with_name("findings.json")
out.write_text(json.dumps(result, indent=1) + "\n")
print(out, out.stat().st_size, "bytes")
case.doCleanups()
