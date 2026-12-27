"""Active scanning. The only part of the harness that sends unrequested traffic, so it
runs only when asked for with --scan.

Unprivileged on purpose: TCP connect scans, no root and no raw packets.
"""
import ipaddress
import xml.etree.ElementTree as ElementTree

from audit.record import safe_name


def parse_ip(text):
    """Return an IPv4 address, or None. Addresses arrive from the network, and only a
    parsed one may ever become part of a command line."""
    try:
        return ipaddress.IPv4Address(str(text))
    except ValueError:
        return None


def parse_networks(texts):
    return [ipaddress.ip_network(text) for text in texts]


def choose_targets(arp_rows, config):
    """Return (normal, gentle) address lists: devices the firewall knows, plus fixed
    extras, and only inside the configured subnets. Devices in skip_macs are left alone."""
    subnets = parse_networks(config["subnets"])
    gentle_nets = parse_networks(config.get("gentle_subnets", []))
    addresses = {parse_ip(row.get("ip")) for row in arp_rows if not row.get("expired")}
    addresses |= {parse_ip(text) for text in config.get("extra", [])}
    skip = {mac.lower() for mac in config.get("skip_macs", [])}
    addresses -= {parse_ip(row.get("ip")) for row in arp_rows if row.get("mac", "").lower() in skip}
    in_scope = sorted(a for a in addresses if a and any(a in net for net in subnets))
    gentle = [str(a) for a in in_scope if any(a in net for net in gentle_nets)]
    return [str(a) for a in in_scope if str(a) not in gentle], gentle


def find_services(nmap_xml):
    """Return (ssh, tls) lists of (address, port) from nmap's own XML."""
    ssh, tls = [], []
    for host in ElementTree.fromstring(nmap_xml).iter("host"):
        address = next((a.get("addr") for a in host.iter("address")
                        if a.get("addrtype") == "ipv4"), None)
        for port in host.iter("port"):
            state, service = port.find("state"), port.find("service")
            if state is None or state.get("state") != "open" or service is None:
                continue
            where = (address, port.get("portid"))
            if service.get("name") == "ssh":
                ssh.append(where)
            elif service.get("tunnel") == "ssl" or service.get("name") == "https":
                tls.append(where)
    return ssh, tls


def network(run, arp_rows, config):
    normal, gentle = choose_targets(arp_rows, config)
    run.manifest["scan_targets"] = {"normal": normal, "gentle": gentle}
    services = {"ssh": [], "tls": []}
    # One nmap per device, so one that hangs or drops off costs only its own result.
    for addresses, options, limit, test_tls in (
            (normal, ["-T3", "--host-timeout", "10m"], 900, True),
            # Cheap cameras can crash: one slow probe at a time, and no TLS testing below.
            (gentle, ["-T2", "--version-light", "--host-timeout", "30m"], 2100, False)):
        for address in addresses:
            xml = run.command("nmap", address,
                              ["nmap", "-sT", "-sV", "-Pn", "-n", *options, "-oX", "-", address],
                              f"network/nmap-{address}.xml", limit)
            try:
                ssh, tls = find_services(xml)
            except ElementTree.ParseError:
                run.manifest["items"][-1].update(ok=False, error="nmap output is not valid XML")
                continue
            services["ssh"] += ssh
            if test_tls:
                services["tls"] += tls

    for address, port in services["ssh"]:
        run.command("ssh-audit", address, ["ssh-audit", "-j", "-t", "10", "-p", port, address],
                    f"network/ssh-audit-{address}-{safe_name(port)}.json", 120)
        # ssh-audit exits 2 or 3 when it has warnings or failures to report: that is a result.
        run.manifest["items"][-1]["ok"] = run.manifest["items"][-1]["exit"] in (0, 2, 3)
    for address, port in services["tls"]:
        run.command("testssl", address,
                    ["testssl", "--quiet", "--color", "0", "--warnings", "batch",
                     "--connect-timeout", "10", "--openssl-timeout", "10", f"{address}:{port}"],
                    f"network/testssl-{address}-{safe_name(port)}.txt", 900)
        # testssl's exit code counts findings; only 242 and up mean it could not run.
        code = run.manifest["items"][-1]["exit"]
        run.manifest["items"][-1]["ok"] = code is not None and 0 <= code < 242
