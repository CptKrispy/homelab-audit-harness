"""Read-only sources: Linux hosts, the OPNsense API and the Tailscale API."""
import base64
import http.client
import io
import json
import shlex
import socket
import ssl
import subprocess
import tarfile
from pathlib import Path
from urllib.parse import urlencode

from audit.record import now, safe_name, sha256
from audit.scan import parse_ip, parse_networks

COLLECTOR = Path(__file__).resolve().parent.parent / "collectors" / "linux.sh"
INSTALLED = Path("/usr/local/sbin/audit-collect")  # root-owned copy, allowed without a password
MAX_FILE = 50 * 1024 * 1024
TAILSCALE = "api.tailscale.com"
LOG_ROWS = 9999  # newest firewall log lines per watched device; OPNsense's own maximum

# Commands whose non-zero exit is an answer, not a failure.
OK_EXITS = {"updates-pacman": {0, 1}}  # pacman -Qu exits 1 when nothing is pending


# --- Linux hosts ------------------------------------------------------------------------

def read_collector_tar(data):
    """Return {name: bytes} from a collector's tar stream.

    The remote host could be compromised, so its tar is only read in memory: plain files
    at the top level, nothing else, and nothing is ever extracted to a path it chose.
    """
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if member.isdir() and name in ("", "."):
                continue
            if not member.isfile() or safe_name(name) != name or member.size > MAX_FILE:
                raise ValueError(f"unexpected entry in collector output: {name!r}")
            files[name] = tar.extractfile(member).read()
    return files


def linux_host(run, host):
    name = host["name"]
    if host["method"] == "ssh":
        # The key is locked to the collector on the far side, so no command is sent.
        argv = ["ssh", "-T", "-i", str(Path(host["key"]).expanduser()),
                "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                "-o", "StrictHostKeyChecking=yes", f"{host['user']}@{host['address']}"]
    elif host["method"] == "sudo":
        # This machine. Without the installed copy, collect.py has already asked for the
        # password; -n means sudo never prompts here.
        argv = ["sudo", "-n", *([str(INSTALLED)] if INSTALLED.exists() else ["sh", str(COLLECTOR)])]
    else:
        raise ValueError(f"unknown method {host['method']!r}")

    started = now()
    done = subprocess.run(argv, capture_output=True, stdin=subprocess.DEVNULL, timeout=1800)
    if done.returncode != 0:
        detail = done.stderr.decode("utf-8", "replace").strip()[-300:]
        run.add("host", name, shlex.join(argv), done.returncode, started=started, error=detail)
        return
    files = read_collector_tar(done.stdout)
    index = files.pop("index.tsv").decode("utf-8", "replace").splitlines()[1:]
    folder = f"hosts/{safe_name(name)}"
    run.add("host", name, shlex.join(argv), 0, started=started)
    for line in index:
        item, code, begin, end, command = line.split("\t", 4)
        # An item owns NAME.out and NAME.err, plus extras such as lynis-report.dat.
        mine = [f for f in files if f in (f"{item}.out", f"{item}.err")
                or (item == "lynis" and f in ("lynis.log", "lynis-report.dat"))]
        saved = [run.save(f"{folder}/{f}", data) for f in mine if (data := files.pop(f))]
        # sshd without host keys means this machine has no SSH server: an answer as well.
        no_server = item == "sshd-effective" and any(
            b"no hostkeys available" in (run.folder / s["file"]).read_bytes() for s in saved)
        entry = run.add("host", name, command, int(code), saved, begin, end,
                        ok=no_server or int(code) in OK_EXITS.get(item, {0}))
        entry["name"] = item
        if item == "collector-sha256":
            check_collector(run, name, saved, folder)
    if files:
        run.add("host", name, "files not listed in the collector's index", 1,
                [run.save(f"{folder}/{f}", data) for f, data in files.items()])


def check_collector(run, name, saved, folder):
    """Compare the script that ran on the host with the reviewed copy in this repo.

    This catches drift and forgotten updates. It cannot catch a host whose root is
    hostile, because that host reports its own hash.
    """
    expected = sha256(COLLECTOR.read_bytes())
    text = (run.folder / saved[0]["file"]).read_text() if saved else ""
    seen = text.split()[0] if text.split() else None
    run.manifest.setdefault("collectors", {})[name] = {
        "sha256": seen, "expected": expected, "match": seen == expected}


# --- HTTPS APIs -------------------------------------------------------------------------

class PinnedAddressHTTPS(http.client.HTTPSConnection):
    """Connect to a fixed IP address, but check the certificate against the host name.

    The firewall is reached by address, because the network's own DNS (which the firewall
    may serve) is part of what is being audited, while its certificate carries its name.
    No proxy support: these requests never go through one.
    """

    def __init__(self, name, address, context, timeout):
        super().__init__(name, timeout=timeout, context=context)
        self.address, self.pinned_context = address, context

    def connect(self):
        raw = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self.pinned_context.wrap_socket(raw, server_hostname=self.host)


def https(method, name, path, headers, body=None, address=None, ca_file=None, timeout=60):
    """One request; returns (status, body). Redirects are never followed, so credentials
    only ever go to the server named here. ca_file pins a self-signed certificate."""
    context = ssl.create_default_context(cafile=ca_file)
    connection = (PinnedAddressHTTPS(name, address, context, timeout) if address else
                  http.client.HTTPSConnection(name, timeout=timeout, context=context))
    try:
        connection.request(method, path, body, headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def api_item(run, source, target, method, url_name, path, headers, save_as, body=None, **options):
    """Make one API call and record it. The manifest gets the URL, never the headers."""
    started, status, data, error = now(), None, b"", None
    try:
        status, data = https(method, url_name, path, headers, body, **options)
    except (OSError, http.client.HTTPException) as problem:
        error = f"{type(problem).__name__}: {problem}"
    command = f"{method} https://{url_name}{path}" + (f" {body}" if body else "")
    files = [run.save(save_as, data)] if data else []
    run.add(source, target, command, status, files, started, error=error, ok=status == 200)
    return data if status == 200 else None


def read_credentials(path):
    """Two values, either bare lines or name=value lines, in the order id, secret."""
    lines = [line.strip() for line in Path(path).expanduser().read_text().splitlines()]
    values = [line.split("=", 1)[1] if line.startswith(("key=", "secret=")) else line
              for line in lines if line]
    if len(values) != 2:
        raise ValueError(f"{path}: expected two lines, the id and the secret")
    return values


def tailnet_names(devices):
    """{LAN address: tailnet name}, from the addresses each device reports for itself."""
    found = {}
    for device in devices:
        name = device.get("name", "").split(".")[0] or device.get("hostname", "")
        for endpoint in (device.get("clientConnectivity") or {}).get("endpoints") or []:
            address = parse_ip(endpoint.rsplit(":", 1)[0])
            if address and address.is_private:
                found[str(address)] = name
    return found


def opnsense(run, config, names):
    """Read the firewall's state. Returns the ARP rows, which feed the scan targets.

    names maps LAN addresses to tailnet names, because ARP rows often have no hostname."""
    key, secret = read_credentials(config["credentials"])
    login = base64.b64encode(f"{key}:{secret}".encode()).decode()
    headers = {"Authorization": f"Basic {login}"}
    options = {"address": config["address"],
               "ca_file": str(Path(config["ca_file"]).expanduser())}
    # rowCount -1 asks for every row instead of the first page.
    everything = json.dumps({"current": 1, "rowCount": -1})

    def call(method, path, save_as, body=None):
        # OPNsense answers 400 to a request that announces JSON but has no body.
        extra = {"Content-Type": "application/json"} if body else {}
        return api_item(run, "opnsense", config["name"], method, config["tls_name"],
                        f"/api/{path}", headers | extra, f"firewall/{save_as}.json", body,
                        **options)

    call("POST", "firewall/alias/search_item", "aliases", everything)
    call("GET", "diagnostics/firewall/pf_statistics/rules", "rules")
    call("POST", "diagnostics/firewall/query_pf_top", "sessions", everything)
    arp = call("POST", "diagnostics/interface/search_arp", "arp", everything)
    rows = json.loads(arp)["rows"] if arp else []

    # The log is far too busy to take whole, so ask only about the devices being watched.
    for address in watched_addresses(rows, config, names):
        # The search matches substrings and log lines are comma-separated, so the commas
        # stop 192.0.2.1 from also matching 192.0.2.10.
        log = call("POST", "diagnostics/log/core/filter", f"log-{safe_name(address)}",
                   json.dumps({"current": 1, "rowCount": LOG_ROWS,
                               "searchPhrase": f",{address},"}))
        if log:
            # "Not in the log" means less when older lines were cut off, so record it.
            answer = json.loads(log)
            run.manifest["items"][-1]["truncated"] = answer["total"] > len(answer["rows"])
    return rows


def watched_addresses(arp_rows, config, names):
    networks = parse_networks(config.get("watch_subnets", []))
    watched = {name.lower() for name in config.get("watch_names", [])}
    found = set()
    for row in arp_rows:
        address = parse_ip(row.get("ip"))
        name = row.get("hostname") or names.get(str(address), "")
        short_name = name.split(".")[0].lower()
        if address and (any(address in net for net in networks) or short_name in watched):
            found.add(str(address))
    return sorted(found)


def tailscale(run, config):
    """Read the tailnet's policy and devices. Returns the devices."""
    client_id, secret = read_credentials(config["credentials"])
    started = now()
    try:
        status, data = https("POST", TAILSCALE, "/api/v2/oauth/token",
                             {"Content-Type": "application/x-www-form-urlencoded"},
                             urlencode({"client_id": client_id, "client_secret": secret}))
        error = None
    except (OSError, http.client.HTTPException) as problem:
        status, data, error = None, b"", f"{type(problem).__name__}: {problem}"
    # The reply is itself a credential: record that the call happened, never its body.
    run.add("tailscale", "tailnet", f"POST https://{TAILSCALE}/api/v2/oauth/token", status,
            started=started, error=error, ok=status == 200)
    if status != 200:
        return []
    headers = {"Authorization": f"Bearer {json.loads(data)['access_token']}",
               "Accept": "application/json"}
    for path, save_as in (("tailnet/-/acl", "policy"), ("tailnet/-/devices?fields=all", "devices")):
        answer = api_item(run, "tailscale", "tailnet", "GET", TAILSCALE, f"/api/v2/{path}",
                          headers, f"tailscale/{save_as}.json")
    return json.loads(answer)["devices"] if answer else []
