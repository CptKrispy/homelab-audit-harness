"""Refuse commits and pushes that contain anything from the real network.

Two kinds of rule:
  * Generic rules, below: any IP, MAC or email address that is not reserved for
    documentation is refused, so real ones never need to be listed anywhere.
  * A private denylist of names (hostnames, people, network names), one per line, kept
    OUTSIDE this repo because the list itself would be a leak.

If the denylist is missing or empty the check fails. A guard that quietly passes when it
is misconfigured is worse than no guard.
"""
import ipaddress
import os
import re
import subprocess
import sys
from pathlib import Path

DENYLIST = Path(os.environ.get("AUDIT_DENYLIST", "~/.config/homelab-audit/denylist")).expanduser()

SAFE_NETWORKS = [ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",  # RFC 5737 documentation
    "127.0.0.0/8", "0.0.0.0/32",
    "2001:db8::/32", "::1/128", "::/128",
)]
SAFE_MAC_PREFIX = "00:00:5e:00:53:"  # RFC 7042 documentation
# Email domains that are safe to publish, and why:
#   example.com, example.org   reserved for documentation (RFC 2606)
#   users.noreply.github.com   GitHub's private commit address, used as the author email
#   github.com                 GitHub's own addresses, such as noreply@github.com
#   anthropic.com              the "Co-Authored-By: Claude <noreply@anthropic.com>" trailer
#                              on commits written with Claude Code
SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "users.noreply.github.com",
                      "github.com", "anthropic.com")


def is_safe_email_domain(domain):
    """The domain itself or a subdomain of it: "notexample.com" must not pass as
    "example.com"."""
    domain = domain.lower()
    return any(domain == safe or domain.endswith("." + safe) for safe in SAFE_EMAIL_DOMAINS)
BAD_PATHS = re.compile(r"(^|/)(runs|[^/]*\.partial)/|(^|/)(config\.xml|inventory\.toml|denylist)$"
                       r"|\.(pem|pcap|key)$")

IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]*\d)")
IPV6 = re.compile(r"(?<![\w:])[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*(?![\w:])")
MAC = re.compile(r"(?<![\w:-])[0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}(?![\w:-])")
EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
SECRET = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY|tskey-[a-z]+-\w{6,}")


def load_denylist(path=None):
    """Return [(line number, compiled pattern)]. Raises if there is nothing to enforce."""
    path = path or DENYLIST
    rules = []
    for number, line in enumerate(path.read_text().splitlines(), 1):
        word = line.strip()
        if word and not word.startswith("#"):
            # Not inside a longer word, so a name like "ann" does not match "annual".
            pattern = rf"(?<![A-Za-z0-9]){re.escape(word)}(?![A-Za-z0-9])"
            rules.append((number, re.compile(pattern, re.IGNORECASE)))
    if not rules:
        raise ValueError(f"{path} has no entries")
    return rules


def is_safe_ip(text):
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return True  # not an address at all, e.g. a time or a version number
    return any(address in net for net in SAFE_NETWORKS)


def problems_in_line(line, denylist):
    """Yield a description of each problem. Never repeats the matched text."""
    if any(not is_safe_ip(m) for m in IPV4.findall(line)):
        yield "IPv4 address outside the documentation ranges"
    # Require a group of 3+ hex digits, so Python slices like [::2] are not addresses.
    if any(re.search(r"[0-9a-fA-F]{3}", m) and not is_safe_ip(m) for m in IPV6.findall(line)):
        yield "IPv6 address outside the documentation range"
    if any(not m.lower().replace("-", ":").startswith(SAFE_MAC_PREFIX) for m in MAC.findall(line)):
        yield "MAC address outside the documentation range"
    if any(not is_safe_email_domain(d) for d in EMAIL.findall(line)):
        yield "email address"
    if SECRET.search(line):
        yield "private key or token"
    for number, pattern in denylist:
        if pattern.search(line):
            yield f"private name (denylist line {number})"


def check_text(label, text, denylist):
    return [f"{label}:{n}: {problem}"
            for n, line in enumerate(text.splitlines(), 1)
            for problem in problems_in_line(line, denylist)]


def check_blob(path, data, denylist):
    found = check_text(f"{path} (file name)", path, denylist)
    if BAD_PATHS.search(path):
        found.append(f"{path}: this kind of file never belongs in the repo")
    if b"\0" in data:
        found.append(f"{path}: binary file, cannot be checked")
    else:
        found += check_text(path, data.decode("utf-8", "replace"), denylist)
    return found


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def check_staged(denylist):
    found = []
    names = git("diff", "--cached", "--name-only", "--diff-filter=d", "-z").decode()
    for path in filter(None, names.split("\0")):
        # ":path" is the staged version, which can differ from the file on disk.
        found += check_blob(path, git("show", f":{path}"), denylist)
    # Commit metadata is published too, and git may guess an email from the hostname.
    for who in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
        found += check_text(who, git("var", who).decode(), denylist)
    return found


def check_push(remote, ref_lines, denylist):
    """Check every commit about to leave this machine: files, messages and authors."""
    found, seen = [], set()
    for line in ref_lines:
        local_ref, local_sha, remote_ref, _ = line.split()
        if set(local_sha) == {"0"}:
            continue  # deleting a remote branch publishes nothing
        found += check_text("ref name", f"{local_ref} {remote_ref}", denylist)
        if git("cat-file", "-t", local_sha).strip() == b"tag":
            found += check_text("tag", git("cat-file", "-p", local_sha).decode(), denylist)
        commits = git("rev-list", local_sha, "--not", f"--remotes={remote}").decode().split()
        found += check_commits(commits, denylist, seen)
    return found


def check_commits(commits, denylist, seen=None):
    """Every file, message and author line in these commits."""
    found, seen = [], set() if seen is None else seen
    for commit in commits:
        text = git("show", "-s", "--format=%an <%ae>%n%cn <%ce>%n%B", commit).decode()
        found += check_text(f"commit {commit[:10]}", text, denylist)
        for entry in filter(None, git("ls-tree", "-r", "-z", commit).decode().split("\0")):
            info, path = entry.split("\t", 1)
            blob = info.split()[2]
            if (blob, path) not in seen:
                seen.add((blob, path))
                found += [f"commit {commit[:10]} {p}"
                          for p in check_blob(path, git("cat-file", "blob", blob), denylist)]
    return found


def main(argv):
    try:
        denylist = load_denylist()
    except (OSError, ValueError) as error:
        print(f"leak check: cannot load the denylist, refusing: {error}", file=sys.stderr)
        return 1
    if argv[:1] == ["staged"]:
        found = check_staged(denylist)
    elif argv[:1] == ["message"] and len(argv) == 2:
        found = check_text("commit message", Path(argv[1]).read_text(), denylist)
    elif argv[:1] == ["push"] and len(argv) == 2:
        found = check_push(argv[1], sys.stdin.read().splitlines(), denylist)
    elif argv[:1] == ["history"]:
        # Everything ever committed, on any branch: for CI, and before going public.
        found = check_commits(git("rev-list", "--all").decode().split(), denylist)
    else:
        print("usage: leakcheck.py staged | message FILE | push REMOTE | history", file=sys.stderr)
        return 2
    for problem in found:
        print(f"leak check: {problem}", file=sys.stderr)
    if found:
        print(f"leak check: refused, {len(found)} problem(s)", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
