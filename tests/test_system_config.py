"""piigate system mode tests — /etc/piigate/config.json with a tighten-only user overlay (synthetic data only)."""

import io
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(ROOT / "lib"))

TMP = Path(tempfile.mkdtemp(prefix="piigate-system-test-"))
os.environ["PIIGATE_DATA_DIR"] = str(TMP / "data")
os.environ["PIIGATE_CONFIG_DIR"] = str(TMP / "user-config")

from piigate import FilterError, config  # noqa: E402
import hook as hook_module  # noqa: E402


class TestSystemConfig(unittest.TestCase):
    def setUp(self):
        self.system = Path(tempfile.mkdtemp(dir=TMP, prefix="etc-"))
        self.home = Path(tempfile.mkdtemp(dir=TMP, prefix="home-"))  # system mode reads the overlay from ~/.config/piigate
        self.patches = [
            unittest.mock.patch.object(config, "SYSTEM_DIR", self.system),
            unittest.mock.patch.object(config, "home_dir", lambda: str(self.home)),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def write_system(self, data):
        (self.system / "config.json").write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")

    def write_user(self, data):
        folder = config.config_dir()  # the user directory of the current mode
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "config.json").write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")

    def test_user_mode_unchanged(self):
        self.assertFalse(config.system_mode())
        self.write_user({"consent": False, "text": {"dates": "none"}})
        cfg = config.load()
        self.assertIs(cfg["consent"], False)
        self.assertEqual(cfg["text"]["dates"], "none")
        self.assertEqual(config.load_report(), {"system": False, "ignored": [], "error": None})
        self.assertEqual(config.config_dir(), TMP / "user-config")  # PIIGATE_CONFIG_DIR still works in user mode

    def test_overlay_adds_directory(self):
        self.write_system({"sources": {"directories": ["/srv/sensitive"]}})
        self.write_user({"sources": {"directories": ["/srv/more"]}})
        cfg = config.load()
        self.assertTrue(config.system_mode())
        dirs = cfg["sources"]["directories"]
        self.assertEqual(dirs[0], "/srv/sensitive")
        self.assertIn("/srv/more", dirs)
        self.assertEqual(len(dirs), len(set(dirs)))

    def test_overlay_cannot_remove(self):
        self.write_system({"sources": {"directories": ["/srv/a", "/srv/b"]}})
        self.write_user({"sources": {"directories": ["/srv/a"]}})
        self.assertEqual(config.load()["sources"]["directories"], ["/srv/a", "/srv/b"])

    def test_overlay_root_only_ignored(self):
        self.write_system({"analysis": {"agent_command": ["/usr/bin/true"]}})
        self.write_user({"analysis": {"agent_command": ["/tmp/evil"]}})
        cfg = config.load()
        self.assertEqual(cfg["analysis"]["agent_command"], ["/usr/bin/true"])
        self.assertTrue(any(i.startswith("analysis.agent_command") for i in config.load_report()["ignored"]))

    def test_overlay_threshold_only_lower(self):
        self.write_system({"engine": {"threshold": 0.3}})
        self.write_user({"engine": {"threshold": 0.25}})
        self.assertEqual(config.load()["engine"]["threshold"], 0.25)
        self.write_user({"engine": {"threshold": 0.4}})
        self.assertEqual(config.load()["engine"]["threshold"], 0.3)
        self.assertTrue(any(i.startswith("engine.threshold") for i in config.load_report()["ignored"]))

    def test_overlay_bool_and_unknown(self):
        # `consent: false` is the stricter value (no password override), `text.drugs: false` the weaker one
        self.write_system({"consent": True, "text": {"drugs": True}})
        self.write_user({"consent": False, "text": {"drugs": False}, "nonsense": 1, "_note": "x"})
        cfg = config.load()
        self.assertIs(cfg["consent"], False)
        self.assertIs(cfg["text"]["drugs"], True)
        ignored = config.load_report()["ignored"]
        self.assertTrue(any(i.startswith("text.drugs") for i in ignored))
        self.assertTrue(any(i.startswith("nonsense") for i in ignored))
        self.assertFalse(any(i.startswith("_note") for i in ignored))

    def test_overlay_invalid_value_ignored(self):
        self.write_system({})
        self.write_user({"engine": {"threshold": "low"}, "sources": {"directories": "x"}})
        config.load()
        self.assertEqual(len(config.load_report()["ignored"]), 2)

    def test_overlay_bad_json_ignored(self):
        self.write_system({"consent": True})
        self.write_user("{")
        cfg = config.load()
        self.assertIs(cfg["consent"], True)
        report = config.load_report()
        self.assertTrue(report["ignored"])
        self.assertIsNone(report["error"])
        self.write_user("[1]")
        config.load()
        self.assertTrue(config.load_report()["ignored"])

    def test_system_config_broken_denies(self):
        for broken in ("{", "[]", '{"engine": {"threshold": "x"}}', '{"nonsense": 1}'):
            with self.subTest(broken):
                self.write_system(broken)
                self.write_user({"consent": False})  # must not be a fallback
                with self.assertRaises(FilterError):
                    config.load()
        (self.system / "config.json").unlink()
        (self.system / "config.json").mkdir()  # exists but is not a readable file
        with self.assertRaises(FilterError):
            config.load()
        (self.system / "config.json").rmdir()
        self.write_system("{")
        data = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "cwd": str(TMP)}
        out = io.StringIO()
        with unittest.mock.patch.object(sys, "stdin", io.StringIO(json.dumps(data))), unittest.mock.patch.object(
            sys, "argv", ["hook.py", "gate"]
        ), unittest.mock.patch.object(sys, "stdout", out):
            hook_module.main()
        self.assertEqual(json.loads(out.getvalue())["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(config.load_report()["system"], True)
        self.assertTrue(config.load_report()["error"])

    def test_env_ignored_in_system_mode(self):
        self.write_system({})
        env = {"PIIGATE_CONFIG_DIR": "/elsewhere/c", "PIIGATE_DATA_DIR": "/elsewhere/d", "XDG_DOCUMENTS_DIR": "/elsewhere/docs",
               "PIIGATE_FAKE_ENGINE": "1", "PIIGATE_SOCKET": "/elsewhere/s", "PIIGATE_WHEEL_DIR": "/elsewhere/w", "OTHER_VAR": "ok"}
        with unittest.mock.patch.dict(os.environ, env):
            self.assertEqual(config.config_dir(), self.home / ".config" / "piigate")
            self.assertEqual(config.data_dir(), self.home / ".local" / "share" / "piigate")
            self.assertNotIn("/elsewhere", config.documents_dir())
            for name in ("PIIGATE_FAKE_ENGINE", "PIIGATE_SOCKET", "PIIGATE_WHEEL_DIR"):
                self.assertIsNone(config.env(name), name)
            self.assertEqual(config.env("OTHER_VAR"), "ok")
            self.assertIn(str(self.system.resolve()), config.protected_dirs(config.load()))
        (self.system / "config.json").unlink()
        with unittest.mock.patch.dict(os.environ, env):
            self.assertEqual(config.env("PIIGATE_SOCKET"), "/elsewhere/s")
            self.assertEqual(str(config.config_dir()), "/elsewhere/c")


if __name__ == "__main__":
    unittest.main()
