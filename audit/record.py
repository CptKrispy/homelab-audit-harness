"""One audit run: a folder of raw output plus a manifest that accounts for every file."""
import hashlib
import json
import os
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from audit import secretscan


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def safe_name(text):
    """Make text usable as one file name. Device names are chosen by strangers."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", text).lstrip(".")[:80] or "unnamed"


class Run:
    """Collects into NAME.partial; finish() gives the folder its final name.

    A folder without a suffix is therefore always one that finished and passed the
    secret check. An interrupted run stays visibly .partial.
    """

    def __init__(self, root, name=None):
        self.root = Path(root)
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.name = name or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
        self.folder = self.root / f"{self.name}.partial"
        self.folder.mkdir(mode=0o700)
        self.manifest = {"run": self.name, "started": now(), "status": "partial", "items": []}

    def save(self, path, data):
        """Write raw bytes unchanged and return the evidence record for them."""
        target = self.folder / path
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # "x" refuses to overwrite: two items must never share one evidence file.
        with open(target, "xb") as handle:
            handle.write(data)
        os.chmod(target, 0o600)
        return {"file": str(path), "bytes": len(data), "sha256": sha256(data)}

    def add(self, source, target, command, exit_code, files=(), started=None, ended=None,
            error=None, ok=None):
        item = {"id": len(self.manifest["items"]) + 1, "source": source, "target": target,
                "command": command, "exit": exit_code,
                "ok": exit_code == 0 if ok is None else ok,
                "started": started or now(), "ended": ended or now(), "files": list(files)}
        if error:
            item["error"] = error
        self.manifest["items"].append(item)
        return item

    def command(self, source, target, argv, path, timeout=60):
        """Run one command, keep its output as evidence, and return its stdout.

        argv is always a list and never goes through a shell, so text that came from the
        network cannot turn into a command.
        """
        started, error, code = now(), None, None
        try:
            done = subprocess.run(argv, capture_output=True, timeout=timeout,
                                  stdin=subprocess.DEVNULL)
            out, err, code = done.stdout, done.stderr, done.returncode
        except subprocess.TimeoutExpired as expired:
            out, err = expired.stdout or b"", expired.stderr or b""
            error = f"timed out after {timeout}s"
        except OSError as problem:
            out, err, error = b"", b"", str(problem)
        files = [self.save(path, out)]
        if err:
            files.append(self.save(f"{path}.stderr", err))
        self.add(source, target, shlex.join(argv), code, files, started, error=error)
        return out

    def finish(self, secret_hits, known_secrets=()):
        """Write the manifest and rename the folder according to the result."""
        failed = [i["id"] for i in self.manifest["items"] if not i["ok"]]
        self.manifest.update(ended=now(), failed_items=failed)
        # The manifest itself holds error text from commands and APIs (an ssh error, an API
        # message), so check it as well, before it is written.
        draft = json.dumps(self.manifest, indent=2).encode()
        secret_hits = secret_hits + [{"file": "manifest.json", "line": line, "rule": rule}
                                     for line, rule in secretscan.scan_bytes(draft, known_secrets)]
        status = "quarantined" if secret_hits else "incomplete" if failed else "complete"
        self.manifest.update(status=status, secret_check=secret_hits)
        self.save("manifest.json", (json.dumps(self.manifest, indent=2) + "\n").encode())
        final = self.root / (f"QUARANTINED-{self.name}" if secret_hits else self.name)
        self.folder.rename(final)
        self.folder = final
        return status
