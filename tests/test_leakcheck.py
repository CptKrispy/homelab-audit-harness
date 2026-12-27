"""The leak check is tested through real git commits and a real push to a scratch remote.

Values that must be refused are built from pieces, because this file has to pass the
same check.
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from audit import leakcheck

REPO = Path(__file__).resolve().parent.parent
PRIVATE_IP = ".".join(["10", "1", "2", "3"])
REAL_MAC = ":".join(["a4", "11", "62", "0a", "0b", "0c"])
TAILNET_V6 = ":".join(["fd7a", "115c", "a1e0", "", "1"])
TOKEN = "tskey" + "-client-" + "abcdef123456"


class Rules(unittest.TestCase):
    def setUp(self):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        self.path = folder / "denylist"
        self.path.write_text("# comment\nzanzibar\nfake name\n")
        self.rules = leakcheck.load_denylist(self.path)

    def problems(self, line):
        return list(leakcheck.problems_in_line(line, self.rules))

    def test_refused(self):
        for line in (f"host {PRIVATE_IP} up", f"{PRIVATE_IP}/24", f"mac={REAL_MAC}",
                     REAL_MAC.replace(":", "-"), TAILNET_V6, "ssh ZANZIBAR", "zanzibar.lan",
                     "a Fake Name here", "someone" + "@" + "mail.test", TOKEN,
                     "-----BEGIN OPENSSH " + "PRIVATE KEY-----"):
            with self.subTest(line=line):
                self.assertTrue(self.problems(line))

    def test_allowed(self):
        for line in ("192.0.2.10 and 203.0.113.0/24", "00:00:5E:00:53:01", "2001:db8::1",
                     "127.0.0.1:8080", "12:34:56", "x[::2]", "version 3.2.5", "zanzibarian",
                     "user@example.com", "2026-01-01T10:00:00Z"):
            with self.subTest(line=line):
                self.assertEqual(self.problems(line), [])

    def test_never_repeats_the_value(self):
        self.assertNotIn("zanzibar", " ".join(self.problems("zanzibar")).lower())

    def test_empty_denylist_is_an_error(self):
        self.path.write_text("# only a comment\n")
        with self.assertRaises(ValueError):
            leakcheck.load_denylist(self.path)


class Hooks(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base)
        self.work = self.base / "work"
        self.work.mkdir()
        for name in ("audit", "hooks"):
            shutil.copytree(REPO / name, self.work / name,
                            ignore=shutil.ignore_patterns("__pycache__"))
        (self.base / "denylist").write_text("zanzibar\n")
        # Drop GIT_* so running these tests from inside a hook cannot touch the real repo.
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(AUDIT_DENYLIST=str(self.base / "denylist"), PYTHONDONTWRITEBYTECODE="1")
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "core.hooksPath", "hooks")
        self.git("init", "-q", "--bare", str(self.base / "remote"))
        self.git("remote", "add", "origin", str(self.base / "remote"))
        self.git("add", ".")
        self.assertEqual(self.git("commit", "-qm", "start").returncode, 0)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.work, env=self.env,
                              capture_output=True, text=True)

    def commit(self, path, text, message="change", *extra):
        target = self.work / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        self.git("add", "-f", path)
        return self.git("commit", "-qm", message, *extra).returncode

    def test_commit_with_real_data_is_refused(self):
        self.assertNotEqual(self.commit("notes.md", f"see {PRIVATE_IP}\n"), 0)

    def test_run_output_is_refused_even_if_forced_past_gitignore(self):
        self.assertNotEqual(self.commit("runs/one/manifest.json", "{}\n"), 0)

    def test_staged_version_is_checked_not_the_one_on_disk(self):
        (self.work / "a.md").write_text(f"{PRIVATE_IP}\n")
        self.git("add", "a.md")
        (self.work / "a.md").write_text("clean now\n")
        self.assertNotEqual(self.git("commit", "-qm", "sneaky").returncode, 0)

    def test_commit_message_is_checked(self):
        self.assertNotEqual(self.commit("a.md", "fine\n", "fix scan of zanzibar"), 0)

    def test_email_domains_match_whole_labels(self):
        at = "@"
        for safe in ("a" + at + "example.com", "a" + at + "mail.example.org",
                     "noreply" + at + "anthropic.com"):
            self.assertEqual(list(leakcheck.problems_in_line(safe, [])), [], safe)
        for sneaky in ("me" + at + "evilgithub.com", "me" + at + "notexample.com",
                       "me" + at + "example.com.evil.net"):
            self.assertEqual(list(leakcheck.problems_in_line(sneaky, [])), ["email address"],
                             sneaky)

    def test_author_email_is_checked(self):
        self.git("config", "user.email", "me" + "@" + "laptop.internal")
        self.assertNotEqual(self.commit("a.md", "fine\n"), 0)

    def test_missing_denylist_refuses(self):
        (self.base / "denylist").unlink()
        self.assertNotEqual(self.commit("a.md", "fine\n"), 0)

    def test_history_checks_every_commit_ever_made(self):
        check = ["python3", "audit/leakcheck.py", "history"]
        clean = subprocess.run(check, cwd=self.work, env=self.env, capture_output=True, text=True)
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.commit("notes.txt", "zanzibar\n", "sneak", "--no-verify")
        self.commit("notes.txt", "fixed\n", "tidy")  # the bad version is still in history
        found = subprocess.run(check, cwd=self.work, env=self.env, capture_output=True, text=True)
        self.assertEqual(found.returncode, 1)
        self.assertIn("notes.txt", found.stderr)

    def test_push_catches_a_commit_that_skipped_the_hook(self):
        self.assertEqual(self.commit("a.md", f"{PRIVATE_IP}\n", "skipped", "--no-verify"), 0)
        # Deleting it in a later commit is not enough: history is published as well.
        self.assertEqual(self.commit("a.md", "clean\n", "cleaned"), 0)
        self.assertNotEqual(self.git("push", "origin", "main").returncode, 0)

    def test_clean_work_commits_and_pushes(self):
        self.assertEqual(self.commit("a.md", "192.0.2.7\n"), 0)
        pushed = self.git("push", "origin", "main")
        self.assertEqual(pushed.returncode, 0, pushed.stderr)


if __name__ == "__main__":
    unittest.main()
