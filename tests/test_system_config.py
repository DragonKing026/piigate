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

from piigate import FilterError, config, engine_socket, local_engine, schema  # noqa: E402
import hook as hook_module  # noqa: E402


class TestSystemConfig(unittest.TestCase):
    def setUp(self):
        self.system = Path(tempfile.mkdtemp(dir=TMP, prefix="etc-"))
        self.home = Path(tempfile.mkdtemp(dir=TMP, prefix="home-"))  # system mode reads the overlay from ~/.config/piigate
        self.patches = [
            unittest.mock.patch.object(config, "SYSTEM_DIR", self.system),
            unittest.mock.patch.object(config, "home_dir", lambda: str(self.home)),
            unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", os.getuid()),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def write_system(self, data):
        file = self.system / "config.json"
        file.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        file.chmod(0o644)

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

    def test_dangling_symlink_denies(self):
        self.write_user({"consent": False})
        (self.system / "config.json").symlink_to(self.system / "missing.json")
        self.assertTrue(config.system_mode())
        with self.assertRaises(FilterError):
            config.load()

    def test_owner_and_mode_checked(self):
        self.write_system({})
        config.load()  # fine
        with unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", os.getuid() + 1):
            with self.assertRaises(FilterError):
                config.load()
            self.assertIn("owned", config.load_report()["error"])
        (self.system / "config.json").chmod(0o666)
        with self.assertRaises(FilterError):
            config.load()
        (self.system / "config.json").chmod(0o644)
        self.system.chmod(0o777)
        try:
            with self.assertRaises(FilterError):
                config.load()
        finally:
            self.system.chmod(0o700)

    def test_system_file_not_probed_overlay_probed_once(self):
        self.write_system({"sources": {"commands": ["\\bssh\\b"]}, "mail_mcp": ["^mcp__a"]})
        with unittest.mock.patch.object(schema, "probe", return_value=None) as probe:
            config.load()
            probe.assert_not_called()
            pattern = "^mcp__unique" + os.urandom(4).hex()
            self.write_user({"mail_mcp": [pattern]})
            cfg = config.load()
            self.assertIn(pattern, cfg["mail_mcp"])
            self.assertEqual(probe.call_count, 1)
            config.load()
            self.assertEqual(probe.call_count, 1)  # cached verdict
        with unittest.mock.patch.object(schema, "probe", return_value="too expensive"):
            self.write_user({"mail_mcp": ["^mcp__other" + os.urandom(4).hex()]})
            config.load()
            self.assertTrue(any(i.startswith("mail_mcp") for i in config.load_report()["ignored"]))

    def test_documents_ignores_user_dirs_and_honours_setting(self):
        (self.home / ".config").mkdir()
        (self.home / ".config" / "user-dirs.dirs").write_text('XDG_DOCUMENTS_DIR="$HOME/Evil"\n')
        self.write_system({})
        self.assertEqual(config.documents_dir(), str(self.home / "Documents"))
        self.write_system({"paths": {"documents": "/srv/docs"}})
        self.assertEqual(config.documents_dir(), "/srv/docs")
        self.assertEqual(config.expand_tilde("{documents}/x"), "/srv/docs/x")
        (self.system / "config.json").unlink()  # user mode: user-dirs.dirs is read as before
        self.assertEqual(config.documents_dir(), str(self.home / "Evil"))

    def test_symlinked_anonymization_dir_not_trusted(self):
        real = self.home / "real"
        real.mkdir()
        (self.home / "Anon").symlink_to(real)
        (self.home / "Good").mkdir()
        self.write_system({"anonymization": {"directory": str(self.home / "Anon")}})
        cfg = config.load()
        self.assertEqual(config.trusted_anonymized_dirs(cfg), [])
        self.assertEqual(config.anonymized_dirs(cfg), [os.path.realpath(real)])  # destination: always present
        self.write_system({"anonymization": {"directory": str(self.home / "Good")}})
        cfg = config.load()
        self.assertEqual(config.trusted_anonymized_dirs(cfg), [os.path.realpath(self.home / "Good")])
        self.assertEqual(config.anonymized_dirs(cfg), [os.path.realpath(self.home / "Good")])

    def test_symlinked_documents_destination_works_gate_does_not_exempt(self):
        from piigate import anonymization, gate

        real = self.home / "elsewhere"
        real.mkdir()
        (self.home / "Documents").symlink_to(real)
        self.write_system({})
        cfg = config.load()
        self.assertEqual(anonymization.results_dir(cfg), Path(os.path.realpath(real / "piigate" / "Anonymized-data")))
        self.assertEqual(config.trusted_anonymized_dirs(cfg), [])
        self.assertEqual(gate.Gate(cfg, str(self.home)).anonymized, [])

    def test_documents_tilde_and_strict_validation(self):
        self.write_system({"paths": {"documents": "~/Dokumenty"}})
        self.assertEqual(config.documents_dir(), str(self.home / "Dokumenty"))
        for bad in ("{documents}/x", "~other/x", "relative/x"):
            self.assertTrue(schema.validate({"paths": {"documents": bad}}), bad)
        for good in ("", "/srv/d", "~", "~/d"):
            self.assertEqual(schema.validate({"paths": {"documents": good}}), [], good)
        self.write_system({"paths": {"documents": "relative/x"}})  # invalid in the schema: the gate denies
        with self.assertRaises(FilterError):
            config.load()
        self.write_system({"paths": {"documents": 5}})
        with self.assertRaises(FilterError):
            config.load()

    def test_xdg_data_and_runtime_ignored(self):
        self.write_system({})
        planted = TMP / "planted"
        with unittest.mock.patch.dict(os.environ, {"XDG_DATA_HOME": str(planted), "XDG_RUNTIME_DIR": str(planted)}):
            self.assertIsNone(config.env("XDG_DATA_HOME"))
            self.assertEqual(local_engine.models_dir(), self.home / ".local" / "share" / "piigate" / "models")
            self.assertFalse(str(engine_socket.runtime_dir()).startswith(str(planted)))
            self.assertFalse(any(str(planted) in d for d in config.protected_dirs(config.load())))
        (self.system / "config.json").unlink()
        with unittest.mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(planted)}):
            self.assertEqual(config.runtime_base(), str(planted))  # user mode unchanged


if __name__ == "__main__":
    unittest.main()
