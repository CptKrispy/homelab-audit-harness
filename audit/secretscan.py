"""Look for secrets in a finished run, before anyone or anything reads it.

Reports the file, line and rule. Never the value.
"""
import re

RULES = {
    "private key": re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "password hash": re.compile(rb"\$(?:y|6|5|1|2[aby]|argon2id?)\$[^\s:]{12,}"),
    "tailscale key": re.compile(rb"tskey-[a-z]+-\w{6,}"),
    "github token": re.compile(rb"\b(?:gh[pousr]_|github_pat_)\w{20,}"),
    "aws key": re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    "json web token": re.compile(rb"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\."),
    "password in url": re.compile(rb"\b[a-z][a-z0-9+.-]*://[^\s/:@\"']+:[^\s/@\"']+@", re.I),
    # name=value or "name": "value". The name must be a whole word, so sudo's NOPASSWD:
    # and sshd's "passwordauthentication yes" do not match.
    "credential assignment": re.compile(
        rb"(?<![A-Za-z0-9])(?:[a-z0-9]+[_-])*(?:password|passwd|secret|token|api[_-]?key|psk)"
        rb"[\"']?\s*[=:]\s*[\"']?(?![\"'\s,}\]]|null\b|none\b|true\b|false\b|yes\b|no\b)"
        rb"[^\s\"',]{6,}", re.I),
}


def scan_bytes(data, known_secrets=()):
    """Return [(line number, rule name)]."""
    hits = []
    for number, line in enumerate(data.split(b"\n"), 1):
        hits += [(number, rule) for rule, pattern in RULES.items() if pattern.search(line)]
        # Our own credentials, by exact value: this catches a leak of any shape.
        if any(secret in line for secret in known_secrets):
            hits.append((number, "a credential this harness uses"))
    return hits


def scan_folder(folder, known_secrets=()):
    return [{"file": str(path.relative_to(folder)), "line": line, "rule": rule}
            for path in sorted(folder.rglob("*")) if path.is_file()
            for line, rule in scan_bytes(path.read_bytes(), known_secrets)]
