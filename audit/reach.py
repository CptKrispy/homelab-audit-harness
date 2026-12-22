"""Connection tests: which of a host's listening ports actually answer, and from where.

"Listening on every interface" is a setting. Whether a port answers from the home network
depends on firewalls and service limits as well, and only a connection test shows that.

Each test opens a TCP connection and closes it again without sending anything. Tests go
only to the inventory's own hosts, and only to ports that host reported listening in this
run, so this runs in the quick scan as well.
"""
import ipaddress
import json
import socket
from concurrent.futures import ThreadPoolExecutor

from audit.record import safe_name

TIMEOUT = 4
PARALLEL = 8


def try_port(address, port, interface=None, timeout=TIMEOUT):
    """Return "open", "refused", "no answer" or "error N"."""
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as connection:
        connection.settimeout(timeout)
        if interface:
            # Pin the test to one network card, so it cannot slip out over Tailscale and
            # report a port as reachable from home when it is not.
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.encode())
        try:
            connection.connect((address, port))
            return "open"
        except ConnectionRefusedError:
            return "refused"
        except TimeoutError:
            return "no answer"  # usually a firewall or service limit dropping it
        except OSError as problem:
            return f"error {problem.errno}"


def vantage_problem(path, addresses):
    """Why this machine can't test the path from here, or None. addresses is the parsed
    output of `ip -json address`, recorded earlier in the run."""
    want = ipaddress.ip_network(path["from_subnet"])
    for card in addresses:
        if path.get("interface") and card.get("ifname") != path["interface"]:
            continue
        for info in card.get("addr_info", []):
            if ipaddress.ip_address(info["local"].split("%")[0]) in want:
                return None
    where = f"{path['interface']} has" if path.get("interface") else "this machine has"
    return f"{where} no address in {path['from_subnet']}, so the {path['name']} test can't run"


def test_host(run, host, ports, paths, addresses):
    """ports: {port: program}. paths: the inventory's [[reach.paths]] for this host."""
    for path in paths:
        command = f"connect tests over {path['name']} to {path['address']}"
        problem = vantage_problem(path, addresses)
        if problem:
            run.add("reach", host, command, None, ok=False, error=problem)
            continue
        numbers = sorted(ports)
        with ThreadPoolExecutor(PARALLEL) as pool:
            results = list(pool.map(
                lambda port: try_port(path["address"], port, path.get("interface")), numbers))
        record = {"host": host, "path": path["name"], "audience": path["audience"],
                  "address": path["address"], "interface": path.get("interface"),
                  "results": [{"port": p, "program": ports[p], "result": r}
                              for p, r in zip(numbers, results)]}
        data = json.dumps(record, indent=1).encode()
        name = f"reach/{safe_name(host)}-{safe_name(path['name'])}.json"
        run.add("reach", host, command, 0, [run.save(name, data)])
