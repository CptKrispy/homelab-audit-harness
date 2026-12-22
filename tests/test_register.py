"""The risk register, and the connection tests that feed the reachability findings."""
import json
import shutil
import socket
import tempfile
import unittest
from datetime import date
from pathlib import Path

from audit import reach, register
from audit.record import Run

ENTRY = {"id": "server/ssh-passwords", "why": "phone needs it", "by": "owner",
         "accepted": date(2026, 1, 1), "review": date(2026, 7, 1)}


class Register(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base)

    def finding(self, key="server/ssh-passwords", details=()):
        return {"id": key, "severity": "medium", "what": "x", "details": list(details)}

    def test_accepted_until_the_review_date(self):
        found = [self.finding()]
        summary = register.apply(found, [ENTRY], [], date(2026, 3, 1))
        self.assertEqual(found[0]["accepted"]["why"], "phone needs it")
        self.assertEqual(summary["accepted"], ["server/ssh-passwords"])
        found = [self.finding()]
        summary = register.apply(found, [ENTRY], [], date(2026, 8, 1))
        self.assertNotIn("accepted", found[0])
        self.assertEqual(summary["review_due"], ["server/ssh-passwords"])

    def test_something_new_breaks_a_covered_acceptance(self):
        entry = ENTRY | {"covers": ["sshd tcp/22"]}
        found = [self.finding(details=["sshd tcp/22", "web tcp/8080"])]
        summary = register.apply(found, [entry], [], date(2026, 3, 1))
        self.assertNotIn("accepted", found[0])
        self.assertEqual(found[0]["acceptance_outgrown"]["not_covered"], ["web tcp/8080"])
        self.assertEqual(summary["outgrown"], ["server/ssh-passwords"])

    def test_an_entry_for_something_gone_is_listed(self):
        summary = register.apply([], [ENTRY], [], date(2026, 3, 1))
        self.assertEqual(summary["not_found"], ["server/ssh-passwords"])

    def test_entries_without_a_reason_or_dates_are_refused(self):
        path = self.base / "accepted.toml"
        path.write_text('[[accepted]]\nid = "a"\nwhy = "b"\nby = "c"\naccepted = 2026-01-01\n'
                        'review = 2026-07-01\n\n[[accepted]]\nid = "d"\nby = "e"\n'
                        'accepted = 2026-01-01\nreview = "someday"\n')
        good, problems = register.load(path)
        self.assertEqual([e["id"] for e in good], ["a"])
        self.assertIn("missing why", problems[0])
        self.assertEqual(register.load(self.base / "missing.toml"), ([], []))


class Reach(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base)
        self.server = socket.socket()
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.addCleanup(self.server.close)
        self.open_port = self.server.getsockname()[1]
        spare = socket.socket()
        spare.bind(("127.0.0.1", 0))
        self.closed_port = spare.getsockname()[1]
        spare.close()

    def test_open_and_refused(self):
        self.assertEqual(reach.try_port("127.0.0.1", self.open_port), "open")
        self.assertEqual(reach.try_port("127.0.0.1", self.closed_port), "refused")

    def test_results_are_recorded_and_a_wrong_vantage_is_not_tested(self):
        run = Run(self.base)
        here = [{"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]}]
        path = {"host": "server", "name": "home", "audience": "home", "address": "127.0.0.1",
                "from_subnet": "127.0.0.0/8"}
        away = path | {"name": "away", "from_subnet": "192.0.2.0/24"}
        reach.test_host(run, "server", {self.open_port: "web", self.closed_port: "old"},
                        [path, away], here)
        first, second = run.manifest["items"]
        self.assertTrue(first["ok"])
        record = json.loads((run.folder / first["files"][0]["file"]).read_text())
        self.assertEqual({r["program"]: r["result"] for r in record["results"]},
                         {"web": "open", "old": "refused"})
        self.assertFalse(second["ok"])
        self.assertIn("no address in 192.0.2.0/24", second["error"])


if __name__ == "__main__":
    unittest.main()
