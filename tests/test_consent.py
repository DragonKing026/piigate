"""piigate consent core tests — hard labels, command key and the per-session consent store (synthetic data only)."""

import hashlib
import os
import shutil
import sys
import tempfile
import time
import unittest
import unittest.mock
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(ROOT / "lib"))

TMP = Path(tempfile.mkdtemp(prefix="piigate-test-"))
os.environ["PIIGATE_DATA_DIR"] = str(TMP / "filter-data")
os.environ["PIIGATE_CONFIG_DIR"] = str(TMP / "config")

from piigate import config, consent, gate, shadow  # noqa: E402


class ConsentTests(unittest.TestCase):
    def test_hard_labels(self):
        for label in consent.HARD:
            self.assertTrue(consent.is_hard(gate.Reason("x", label)), label)
        for label in ("sensitive-dir", "data-file", "built-script", "stdin-receiver"):
            self.assertFalse(consent.is_hard(gate.Reason("x", label)), label)
        self.assertTrue(consent.is_hard("plain str"))
        # concatenation drops the label, so the result counts as hard
        self.assertTrue(consent.is_hard(gate.Reason("x", "data-file") + ""))

    def test_every_hard_label_exists(self):
        # "human-only-precise" is a shadow FEATURE (an ablation name), not a reason label; the brief keeps it in HARD as a safety margin
        self.assertTrue(consent.HARD - {"human-only-precise"} <= set(shadow.REASON_LABELS))
        self.assertIn("human-only-precise", shadow.FEATURES)

    def test_modes(self):
        self.assertEqual(consent.ASK_MODES, {"default", "acceptEdits", "plan", None})
        self.assertEqual(consent.PASSWORD_MODES, {"auto", "bypassPermissions"})

    def test_key_ignores_description_and_timeout(self):
        a = consent.command_key("s", "Bash", {"command": "cat x.csv", "description": "a", "timeout": 5})
        b = consent.command_key("s", "Bash", {"command": "cat x.csv", "description": "b"})
        self.assertEqual(a, b)

    def test_key_differs_for_other_command_or_session(self):
        base = consent.command_key("s", "Bash", {"command": "cat x.csv"})
        self.assertNotEqual(base, consent.command_key("s", "Bash", {"command": "cat x.csv "}))
        self.assertNotEqual(base, consent.command_key("t", "Bash", {"command": "cat x.csv"}))
        self.assertNotEqual(base, consent.command_key("s", "Read", {"command": "cat x.csv"}))

    def test_store_grant_and_pending(self):
        store = consent.Store("sess-1")
        key = consent.command_key("sess-1", "Bash", {"command": "cat x.csv"})
        store.add_pending(key)
        self.assertFalse(store.is_granted(key))
        self.assertTrue(store.promote_pending(key))
        self.assertTrue(store.is_granted(key))
        self.assertFalse(store.promote_pending(key))
        self.assertFalse(consent.Store("sess-2").is_granted(key))
        store.grant("other")
        self.assertTrue(consent.Store("sess-1").is_granted("other"))

    def test_pending_expires(self):
        store = consent.Store("sess-exp")
        with unittest.mock.patch("time.time", return_value=1_000_000.0):
            store.add_pending("k")
        with unittest.mock.patch("time.time", return_value=1_000_000.0 + 16 * 60):
            self.assertFalse(store.promote_pending("k"))
            self.assertFalse(store.is_granted("k"))

    def test_store_file_mode_0600_and_old_files_purged(self):
        store = consent.Store("sess-mode")
        store.grant("k")
        name = hashlib.sha256(b"sess-mode").hexdigest()[:32] + ".json"
        path = config.data_dir() / "consents" / name
        self.assertTrue(path.is_file())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        old = path.parent / ("0" * 32 + ".json")
        old.write_text("{}", encoding="utf-8")
        stale = time.time() - 25 * 3600
        os.utime(old, (stale, stale))
        consent.Store("sess-new")
        self.assertFalse(old.exists())
        self.assertTrue(path.exists())

    def test_enabled(self):
        self.assertTrue(consent.enabled({}))
        self.assertTrue(consent.enabled({"consent": True}))
        self.assertFalse(consent.enabled({"consent": False}))

    def test_purge_removes_stale_lock_and_tmp_files(self):
        d = config.data_dir() / "consents"
        consent.Store("sess-purge")
        stale = time.time() - 25 * 3600
        for name in ("a.json.lock", "b.json.deadbeef.tmp", "c.txt"):
            (d / name).write_text("x", encoding="utf-8")
            os.utime(d / name, (stale, stale))
        fresh = d / "fresh.lock"
        fresh.write_text("x", encoding="utf-8")
        consent.Store("sess-purge")
        for name in ("a.json.lock", "b.json.deadbeef.tmp", "c.txt"):
            self.assertFalse((d / name).exists(), name)
        self.assertTrue(fresh.exists())

    def test_lock_symlink_is_not_followed(self):
        store = consent.Store("sess-link-lock")
        target = TMP / "lock-target"
        target.write_text("keep", encoding="utf-8")
        link = store.dir / (store.path.name + ".lock")
        link.unlink(missing_ok=True)
        link.symlink_to(target)
        with self.assertRaises(OSError):
            store.grant("k")
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_tmp_symlink_is_not_followed(self):
        store = consent.Store("sess-link-tmp")
        target = TMP / "tmp-target"
        target.write_text("keep", encoding="utf-8")

        def planted(_n):
            return "fixed"

        link = store.dir / f"{store.path.name}.fixed.tmp"
        link.unlink(missing_ok=True)
        link.symlink_to(target)
        with unittest.mock.patch("secrets.token_hex", planted), self.assertRaises(OSError):
            store.grant("k")
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")
        link.unlink()


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
