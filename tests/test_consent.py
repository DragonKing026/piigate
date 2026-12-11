"""piigate consent core tests — hard labels, command key and the per-session consent store (synthetic data only)."""

import hashlib
import os
import shutil
import subprocess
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


class PasswordDialogTests(unittest.TestCase):
    ENV = {"DISPLAY": ":0"}

    def run_dialog(self, run=None, which="/usr/bin/rootwhy", env=None, **kw):
        env = self.ENV if env is None else env
        with (
            unittest.mock.patch.dict(os.environ, env, clear=False),
            unittest.mock.patch("shutil.which", return_value=which),
            unittest.mock.patch("subprocess.run", run or unittest.mock.Mock()) as sp,
        ):
            return consent.confirm_password("why", **kw), sp

    def test_no_display_is_unavailable(self):
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("DISPLAY", None)
            os.environ.pop("WAYLAND_DISPLAY", None)
            self.assertFalse(consent.have_display())
            with unittest.mock.patch("subprocess.run") as sp:
                self.assertEqual(consent.confirm_password("why"), "unavailable")
                sp.assert_not_called()

    def test_have_display(self):
        with unittest.mock.patch.dict(os.environ, {"WAYLAND_DISPLAY": "wayland-1"}):
            self.assertTrue(consent.have_display())

    def test_no_rootwhy_is_unavailable(self):
        result, sp = self.run_dialog(which=None)
        self.assertEqual(result, "unavailable")
        sp.assert_not_called()

    def test_sudo_exit_codes(self):
        def make(code, state=None, exc=None):
            def run(cmd, env=None, **kw):
                if exc:
                    raise exc
                if state:
                    Path(env["ROOTWHY_STATE"]).write_text(state)
                return subprocess.CompletedProcess(cmd, code)

            return run

        self.assertEqual(self.run_dialog(make(0))[0], "granted")
        self.assertEqual(self.run_dialog(make(1, "cancelled\n"))[0], "cancelled")
        self.assertEqual(self.run_dialog(make(1))[0], "refused")
        self.assertEqual(self.run_dialog(make(0, exc=subprocess.TimeoutExpired("sudo", 120)))[0], "unavailable")
        self.assertEqual(self.run_dialog(make(0, exc=OSError("boom")))[0], "unavailable")

    def test_sudo_invocation_and_environment(self):
        seen = {}

        def run(cmd, env=None, **kw):
            seen.update(cmd=cmd, env=env, kw=kw)
            return subprocess.CompletedProcess(cmd, 0)

        with unittest.mock.patch.dict(os.environ, {"ROOTWHY_X": "1", "JAKO_ROOT_X": "1", "SUDO_X": "1", "KEEP": "1"}):
            result, _ = self.run_dialog(run, timeout_s=7)
        self.assertEqual(result, "granted")
        self.assertEqual(seen["cmd"], ["/usr/bin/sudo", "-k", "-A", "--", "/usr/bin/true"])
        env = seen["env"]
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertEqual(env["SUDO_ASKPASS"], os.path.realpath("/usr/bin/rootwhy"))
        self.assertEqual(env["ROOTWHY_MODE"], "askpass")
        self.assertEqual(env["ROOTWHY_REASON"], "why")
        self.assertNotIn("ROOTWHY_X", env)
        self.assertNotIn("JAKO_ROOT_X", env)
        self.assertNotIn("SUDO_X", env)
        self.assertEqual(env["KEEP"], "1")
        self.assertEqual(seen["kw"]["timeout"], 7)
        self.assertFalse(Path(env["ROOTWHY_STATE"]).exists())

    def test_description_truncated_to_290(self):
        seen = {}

        def run(cmd, env=None, **kw):
            seen["reason"] = env["ROOTWHY_REASON"]
            return subprocess.CompletedProcess(cmd, 0)

        with (
            unittest.mock.patch.dict(os.environ, self.ENV),
            unittest.mock.patch("shutil.which", return_value="/usr/bin/rootwhy"),
            unittest.mock.patch("subprocess.run", run),
        ):
            consent.confirm_password("x" * 500)
        self.assertEqual(len(seen["reason"]), 290)
        self.assertTrue(seen["reason"].endswith("…"))

    def test_need_display_false_skips_display_check(self):
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("DISPLAY", None)
            os.environ.pop("WAYLAND_DISPLAY", None)
            with (
                unittest.mock.patch("shutil.which", return_value="/usr/bin/rootwhy"),
                unittest.mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 0)),
            ):
                self.assertEqual(consent.confirm_password("x", need_display=False), "granted")


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
