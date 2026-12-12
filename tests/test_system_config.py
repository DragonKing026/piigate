"""piigate system mode tests — /etc/piigate/config.json with a tighten-only user overlay (synthetic data only)."""

import io
import json
import os
import shutil
import subprocess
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

from piigate import FilterError, admin, config, consent, engine_socket, local_engine, project, schema  # noqa: E402
import cli as cli_module  # noqa: E402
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

    def guarded_load(self):
        import signal

        def boom(*_):
            raise AssertionError("config.load() hung")

        old = signal.signal(signal.SIGALRM, boom)
        signal.alarm(10)
        try:
            return config.load(), config.load_report()
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)

    def test_overlay_fifo_does_not_hang(self):
        self.write_system({})
        folder = config.config_dir()
        folder.mkdir(parents=True, exist_ok=True)
        os.mkfifo(folder / "config.json")
        _, report = self.guarded_load()
        self.assertTrue(any("not a regular file" in i for i in report["ignored"]), report)

    def test_overlay_symlink_to_dev_zero_is_bounded(self):
        self.write_system({})
        folder = config.config_dir()
        folder.mkdir(parents=True, exist_ok=True)
        os.symlink("/dev/zero", folder / "config.json")
        _, report = self.guarded_load()
        self.assertTrue(any("not a regular file" in i for i in report["ignored"]), report)

    def test_overlay_over_the_cap(self):
        self.write_system({})
        self.write_user('{"_pad": "' + "x" * config.MAX_CONFIG_BYTES + '"}')
        _, report = self.guarded_load()
        self.assertTrue(any("larger than" in i for i in report["ignored"]), report)

    def test_overlay_symlink_to_regular_file_is_followed(self):
        self.write_system({"sources": {"directories": ["/srv/a"]}})
        folder = config.config_dir()
        folder.mkdir(parents=True, exist_ok=True)
        real = self.home / "dotfiles-config.json"
        real.write_text(json.dumps({"sources": {"directories": ["/srv/b"]}}), encoding="utf-8")
        os.symlink(real, folder / "config.json")
        cfg, report = self.guarded_load()
        self.assertIn("/srv/b", cfg["sources"]["directories"])
        self.assertEqual(report["ignored"], [])

    def test_system_file_fifo_is_an_error(self):
        os.mkfifo(self.system / "config.json")
        with self.assertRaises(Exception):  # noqa: B017 — FilterError, and above all: it returns
            self.guarded_load()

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


class TestSystemSnapshots(unittest.TestCase):
    """Task 4: snapshots in /etc through the helper, password confirmation with the root-owned askpass."""

    def setUp(self):
        self.system = Path(tempfile.mkdtemp(dir=TMP, prefix="etc4-"))
        (self.system / "config.json").write_text("{}", encoding="utf-8")
        self.home = Path(tempfile.mkdtemp(dir=TMP, prefix="home4-"))
        self.bin = Path(tempfile.mkdtemp(dir=TMP, prefix="bin4-"))
        self.rootwhy = self.bin / "rootwhy"
        self.rootwhy.write_text("#!/bin/sh\n")
        self.rootwhy.chmod(0o755)
        self.bin.chmod(0o755)
        for p in (
            unittest.mock.patch.object(config, "SYSTEM_DIR", self.system),
            unittest.mock.patch.object(config, "home_dir", lambda: str(self.home)),
            unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", os.getuid()),
            unittest.mock.patch.object(consent, "ASKPASS_SYSTEM", str(self.rootwhy)),
            unittest.mock.patch.object(consent, "ASKPASS_DIRS", (str(self.bin),)),
            unittest.mock.patch.object(consent, "ASKPASS_OWNER_UID", os.getuid()),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.proj = Path(tempfile.mkdtemp(dir=TMP, prefix="proj4-")).resolve()
        (self.proj / ".claude").mkdir()

    def write_project(self, data):
        (self.proj / ".claude" / "piigate.json").write_text(json.dumps(data), encoding="utf-8")

    def write_snapshot(self, approved):
        directory = self.system / "projekty"
        directory.mkdir(exist_ok=True)
        (directory / f"{project._key(str(self.proj))}.json").write_text(
            json.dumps({"path": str(self.proj), "approved": approved}), encoding="utf-8"
        )

    # askpass

    def test_askpass_system_root_owned(self):
        self.assertEqual(consent.askpass(), str(self.rootwhy))
        with unittest.mock.patch.object(consent, "ASKPASS_OWNER_UID", os.getuid() + 1):
            self.assertIsNone(consent.askpass())  # not owned by "root"

    def test_askpass_system_refuses_writable_symlink_and_missing(self):
        self.rootwhy.chmod(0o775)
        self.assertIsNone(consent.askpass())
        self.rootwhy.chmod(0o755)
        self.bin.chmod(0o777)
        self.assertIsNone(consent.askpass())  # a parent directory others can write to
        self.bin.chmod(0o755)
        real = self.bin / "real"
        real.write_text("#!/bin/sh\n")
        real.chmod(0o755)
        self.rootwhy.unlink()
        self.rootwhy.symlink_to(real)
        self.assertIsNone(consent.askpass())  # a symlink
        self.rootwhy.unlink()
        self.assertIsNone(consent.askpass())  # missing

    def test_askpass_needs_the_mode_status_checks(self):
        """M4: askpass trusts rootwhy only under the rule `piigate status` checks: root's regular file, exactly 0755."""
        from piigate import system

        self.assertEqual(consent.ASKPASS_MODE, system.ROOTWHY_MODE)
        for mode in (0o750, 0o555, 0o4755):
            self.rootwhy.chmod(mode)
            self.assertIsNone(consent.askpass(), oct(mode))
        self.rootwhy.chmod(0o755)
        self.assertEqual(consent.askpass(), str(self.rootwhy))

    def test_askpass_user_mode_unchanged(self):
        (self.system / "config.json").unlink()
        with unittest.mock.patch("shutil.which", return_value="/somewhere/rootwhy") as which:
            self.assertEqual(consent.askpass(), "/somewhere/rootwhy")
            which.assert_called_once_with("rootwhy")

    def test_system_dialog_never_uses_path(self):
        seen = []

        def run(cmd, env=None, **kw):
            seen.append((cmd, env))
            return subprocess.CompletedProcess(cmd, 1 if "-n" in cmd else 0)

        planted = {"PATH": "/tmp/evil", "SUDO_ASKPASS": "/tmp/evil/rootwhy", "LD_PRELOAD": "/tmp/x.so", "DISPLAY": ":0",
                   "XDG_RUNTIME_DIR": "/tmp/evil"}
        with (
            unittest.mock.patch.dict(os.environ, planted),
            unittest.mock.patch("shutil.which", side_effect=AssertionError("PATH lookup")),
            unittest.mock.patch("subprocess.run", run),
            unittest.mock.patch.object(config, "runtime_base", lambda: str(self.home)),
        ):
            self.assertEqual(consent.confirm_password("why", need_display=False), "granted")
        env = seen[-1][1]
        self.assertEqual(env["SUDO_ASKPASS"], str(self.rootwhy))
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertNotIn("LD_PRELOAD", env)
        self.assertEqual(env["XDG_RUNTIME_DIR"], str(self.home))
        self.assertTrue(env["ROOTWHY_STATE"].startswith(str(self.home)))  # not under the planted XDG_RUNTIME_DIR

    def test_system_dialog_without_root_rootwhy_is_unavailable(self):
        self.rootwhy.chmod(0o777)
        with unittest.mock.patch("subprocess.run") as sp:
            result = consent.confirm_password("why", need_display=False)
        self.assertEqual(result, "unavailable")
        self.assertIn("root-owned rootwhy", result.detail)
        sp.assert_not_called()

    def test_state_fallback_private_dir_when_no_runtime(self):
        with unittest.mock.patch.object(config, "runtime_base", lambda: None), \
                unittest.mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": "/tmp/evil"}):
            state = consent._make_state()
        self.assertTrue(state.startswith(str(config.data_dir() / "run")))
        self.assertEqual(os.stat(config.data_dir() / "run").st_mode & 0o777, 0o700)
        os.unlink(state)

    # snapshots

    def test_snapshot_dir_system(self):
        self.assertEqual(project.snapshot_dir(), self.system / "projekty")

    def test_verified_stays_in_data_dir(self):
        with unittest.mock.patch.object(project, "_probe", return_value=None):
            self.assertIsNone(project._verified("abc", ["x+"]))
        self.assertTrue((config.data_dir() / "projects" / "verified.json").is_file())
        self.assertFalse((self.system / "projekty" / "verified.json").exists())

    def test_save_uses_helper(self):
        self.write_project({"directories": ["/srv/a"]})
        with unittest.mock.patch.object(project, "add_via_helper", return_value=True) as helper:
            st = project.state(str(self.proj))
        helper.assert_called_once_with(str(self.proj))
        self.assertEqual(st["directories"], ["/srv/a"])
        self.assertFalse((self.system / "projekty").exists())  # the user side wrote nothing

    def test_no_helper_call_when_snapshot_is_current(self):
        self.write_project({"directories": ["/srv/a"]})
        self.write_snapshot(project.load_current(str(self.proj)))
        with unittest.mock.patch.object(project, "add_via_helper") as helper:
            project.state(str(self.proj))
        helper.assert_not_called()

    def test_no_helper_call_on_removal(self):
        self.write_snapshot(project.validate({"directories": ["/srv/a", "/srv/b"]}, "t"))
        self.write_project({"directories": ["/srv/a"]})
        with unittest.mock.patch.object(project, "add_via_helper") as helper:
            st = project.state(str(self.proj))
        helper.assert_not_called()
        self.assertEqual(st["directories"], ["/srv/a", "/srv/b"])  # the union still applies
        self.assertEqual(st["pending"], {"directories": ["/srv/b"]})

    def test_failed_helper_blocks_the_project_and_retries(self):
        self.write_project({"directories": ["/srv/a"]})
        # a marker planted by the agent has no effect (no failure state is read from user-writable places)
        planted = config.data_dir() / "projects" / f"add-failed-{project._key(str(self.proj))}"
        planted.parent.mkdir(parents=True, exist_ok=True)
        planted.write_text("{}")
        os.utime(planted, (4102444800, 4102444800))  # year 2100
        with unittest.mock.patch.object(project, "add_via_helper", return_value=False) as helper:
            first = project.state(str(self.proj))
            second = project.state(str(self.proj))
        self.assertEqual(helper.call_count, 2)  # tried again, no backoff
        for st in (first, second):
            self.assertIn("could not record", st["error"])
            self.assertNotIn("directories", st)
        # a fresh marker does not suppress the call either
        planted.touch()
        with unittest.mock.patch.object(project, "add_via_helper", return_value=True) as helper:
            st = project.state(str(self.proj))
        helper.assert_called_once()
        self.assertNotIn("error", st)
        self.assertEqual(st["directories"], ["/srv/a"])

    def test_untrusted_admin_skips_pkexec(self):
        with (
            unittest.mock.patch.object(project, "ADMIN", str(self.rootwhy)),
            unittest.mock.patch.object(project, "ADMIN_OWNER_UID", os.getuid()),
            unittest.mock.patch("subprocess.run") as sp,
        ):
            self.rootwhy.chmod(0o775)
            self.assertFalse(project.add_via_helper("/p/x"))
            sp.assert_not_called()
            self.assertFalse(project._admin_trusted())
            self.rootwhy.chmod(0o755)
            sp.return_value = subprocess.CompletedProcess([], 0)
            self.assertTrue(project.add_via_helper("/p/x"))
        with unittest.mock.patch.object(project, "ADMIN_OWNER_UID", os.getuid() + 1), unittest.mock.patch.object(
            project, "ADMIN", str(self.rootwhy)
        ):
            self.assertFalse(project._admin_trusted())  # not owned by root

    def test_system_load_current_applies_helper_rules(self):
        real = self.proj / "real.json"
        real.write_text("{}")
        (self.proj / ".claude" / "piigate.json").symlink_to(real)
        self.assertIn("symlinks", project.state(str(self.proj))["error"])
        (self.proj / ".claude" / "piigate.json").unlink()
        self.write_project({"directories": [f"/d/{i}" for i in range(201)]})
        self.assertIn("more than 200", project.state(str(self.proj))["error"])
        (self.proj / ".claude" / "piigate.json").write_text(" " * (project.MAX_FILE_SIZE + 1))
        self.assertIn("larger than", project.state(str(self.proj))["error"])
        other = Path(tempfile.mkdtemp(dir=TMP, prefix="proj4b-")).resolve()
        (other / "elsewhere").mkdir()
        (other / "elsewhere" / "piigate.json").write_text("{}")
        (other / ".claude").symlink_to(other / "elsewhere")
        self.assertEqual(project.find(str(other)), str(other))
        self.assertIn("not a plain directory", project.state(str(other))["error"])
        self.assertEqual(admin.MAX_LIST_ENTRIES, project.MAX_LIST_ENTRIES)

    def test_system_load_current_fifo_does_not_hang(self):
        """M1: a FIFO as the project file is refused at once (O_NONBLOCK + S_ISREG), it does not block the hook."""
        import threading

        fifo = self.proj / ".claude" / "piigate.json"
        os.mkfifo(fifo)
        result: list = []

        def read():
            try:
                project.load_current(str(self.proj))
                result.append("returned")
            except Exception as e:  # noqa: BLE001
                result.append(str(e))

        t = threading.Thread(target=read, daemon=True)
        t.start()
        t.join(10)
        if t.is_alive():  # unblock the reader so the test process can finish, then fail
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
            t.join(10)
            self.fail("load_current blocked on a FIFO")
        self.assertIn("not a regular file", result[0])

    # user-mode (cache) snapshots are not read in system mode

    def write_legacy(self, approved, root=None):
        root = str(root or self.proj)
        directory = config.data_dir() / "projects"
        directory.mkdir(parents=True, exist_ok=True)
        (directory / f"{project._key(root)}.json").write_text(json.dumps({"path": root, "approved": approved}))

    def test_planted_cache_snapshot_has_no_effect(self):
        self.write_legacy(project.validate({"directories": ["/srv/a", "/srv/b"]}, "t"))
        self.write_project({"directories": ["/srv/a"]})
        self.assertIsNone(project.load_snapshot(str(self.proj)))
        with unittest.mock.patch.object(project, "add_via_helper", return_value=True) as helper:
            st = project.state(str(self.proj))
        helper.assert_called_once()  # no pending removal from the planted file; the additions go to the helper
        self.assertEqual(st["pending"], {})
        self.assertEqual(st["directories"], ["/srv/a"])
        # a planted snapshot of a subdirectory does not make it the project (find) and is not listed
        sub = self.proj / "sub"
        sub.mkdir()
        self.write_legacy(project.validate({"directories": ["/srv/x"]}, "t"), root=sub)
        self.assertEqual(project.find(str(sub)), str(self.proj))
        self.assertEqual(project.find_all(str(sub)), [str(self.proj)])
        self.assertEqual(project.snapshot_files(), [])

    def test_nested_empty_project_does_not_shadow_the_ancestor(self):
        self.write_project({"directories": ["/srv/a"], "patterns": [{"pattern": "ID\\d{1,9}", "label": "PAT_ID"}]})
        self.write_snapshot(project.load_current(str(self.proj)))
        sub = self.proj / "sub"
        (sub / ".claude").mkdir(parents=True)
        (sub / ".claude" / "piigate.json").write_text("{}")
        self.assertEqual(project.find_all(str(sub)), [str(sub), str(self.proj)])
        with unittest.mock.patch.object(project, "add_via_helper", return_value=True):
            merged = project.merged_state([str(sub), str(self.proj)])
        self.assertIn("/srv/a", merged["directories"])
        self.assertEqual([w["label"] for w in merged["patterns"]], ["PAT_ID"])
        # user mode: the nearest project only, as before
        (self.system / "config.json").unlink()
        self.assertEqual(project.find(str(sub)), str(sub))
        with unittest.mock.patch.dict(os.environ, {"PIIGATE_DATA_DIR": str(self.home / "d")}):
            merged = project.merged_state([str(sub)])
        self.assertEqual(merged["directories"], [])

    def test_add_via_helper_command(self):
        seen = {}

        def run(cmd, **kw):
            seen.update(cmd=cmd, kw=kw)
            return subprocess.CompletedProcess(cmd, 0)

        with unittest.mock.patch("subprocess.run", run), unittest.mock.patch.object(project, "_admin_trusted", lambda: True):
            self.assertTrue(project.add_via_helper("/p/x"))
        self.assertEqual(seen["cmd"], ["/usr/bin/pkexec", "/usr/local/libexec/piigate/project-add", "/p/x"])
        self.assertEqual(seen["kw"]["stdin"], subprocess.DEVNULL)
        self.assertEqual(seen["kw"]["timeout"], 3)
        self.assertEqual(set(seen["kw"]["env"]), {"PATH", "LANG"})
        with unittest.mock.patch.object(project, "_admin_trusted", lambda: True):
            with unittest.mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("x", 3)):
                self.assertFalse(project.add_via_helper("/p/x"))
            with unittest.mock.patch("subprocess.run", return_value=subprocess.CompletedProcess([], 1)):
                self.assertFalse(project.add_via_helper("/p/x"))

    def test_user_mode_save_unchanged(self):
        (self.system / "config.json").unlink()
        with unittest.mock.patch.dict(os.environ, {"PIIGATE_DATA_DIR": str(self.home / "d")}):
            self.write_project({"directories": ["/srv/a"]})
            with unittest.mock.patch.object(project, "add_via_helper") as helper:
                project.state(str(self.proj))
            helper.assert_not_called()
            self.assertTrue(any((self.home / "d" / "projects").glob("*.json")))

    # CLI

    def test_admin_argv_shape(self):
        ops = [admin.Op("shell_shadow", "=", "true"), admin.Op("sources.directories", "+=", "/srv/x")]
        self.assertEqual(
            cli_module.admin_argv(ops, "why"),
            ["/usr/bin/sudo", "-k", "-A", "--", "/opt/piigate/current/bin/piigate-admin", "set",
             "shell_shadow=true", "sources.directories+=/srv/x", "--opis", "why"],
        )

    def approve(self, granted=True):
        calls = []

        def fake(argv, description, explain, timeout_s=0, **kw):
            calls.append(argv)
            return consent.Outcome("granted" if granted else "refused")

        with (
            unittest.mock.patch.object(consent, "run_privileged", fake),
            unittest.mock.patch.object(cli_module, "_agent", lambda: False),
            unittest.mock.patch("os.getcwd", return_value=str(self.proj)),
            unittest.mock.patch("sys.stderr", io.StringIO()) as err,
            unittest.mock.patch("sys.stdout", io.StringIO()),
        ):
            code = cli_module.project_cmd(unittest.mock.Mock(file="approve"), {})
        return code, calls, err.getvalue()

    def test_project_approve_runs_helper_with_expected_diff(self):
        self.write_snapshot(project.validate({"directories": ["/srv/a", "/srv/b"], "consent": False}, "t"))
        self.write_project({"directories": ["/srv/a", "/srv/c"], "consent": True})
        code, calls, _ = self.approve()
        self.assertEqual(code, 0)
        self.assertEqual(
            calls,
            [["/usr/bin/sudo", "-k", "-A", "--", "/opt/piigate/current/bin/piigate-admin", "project-approve", str(self.proj),
              "consent-=false", "directories+=/srv/c", "directories-=/srv/b"]],
        )
        self.assertFalse((self.system / "projekty" / f"{project._key(str(self.proj))}.json").read_text().count("/srv/c"))

    def test_project_approve_refuses_when_too_large(self):
        self.write_snapshot(project.validate({"directories": [f"/d/{i}" for i in range(30)]}, "t"))
        self.write_project({})
        code, calls, err = self.approve()
        self.assertEqual(code, 2)
        self.assertEqual(calls, [])
        self.assertIn("too many changes", err)

    def test_project_approve_denied_without_root_rootwhy(self):
        self.write_snapshot(project.validate({"directories": ["/srv/b"]}, "t"))
        self.write_project({})
        self.rootwhy.chmod(0o777)
        code, calls, err = self.approve()
        self.assertEqual(code, 4)
        self.assertEqual(calls, [])
        self.assertIn("root-owned rootwhy", err)

    def test_shadow_on_goes_through_the_helper(self):
        calls = []

        def fake(argv, description, explain, timeout_s=0, **kw):
            calls.append(argv)
            return consent.Outcome("granted")

        arg = unittest.mock.Mock(command="shadow-on", skeletons=False)
        with (
            unittest.mock.patch.object(consent, "run_privileged", fake),
            unittest.mock.patch.object(cli_module, "_agent", lambda: False),
            unittest.mock.patch("sys.stdout", io.StringIO()),
        ):
            self.assertEqual(cli_module.shadow_cmd(arg, {}), 0)
        self.assertEqual(calls[0][:7], ["/usr/bin/sudo", "-k", "-A", "--", project.ADMIN, "set", "shell_shadow=true"])
        self.assertEqual(calls[0][7], "--opis")
        self.assertFalse((self.home / ".config" / "piigate" / "config.json").exists())  # nothing written locally


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
