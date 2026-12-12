"""piigate consent core tests — hard labels, command key and the per-session consent store (synthetic data only)."""

import hashlib
import itertools
import json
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
sys.path.insert(0, str(TESTS_DIR))

TMP = Path(tempfile.mkdtemp(prefix="piigate-test-"))
os.environ["PIIGATE_DATA_DIR"] = str(TMP / "filter-data")
os.environ["PIIGATE_CONFIG_DIR"] = str(TMP / "config")

from piigate import config, consent, gate, shadow  # noqa: E402

sys.path.insert(0, str(ROOT / "lib"))
import hook as hook_module  # noqa: E402
import fixtures as dt  # noqa: E402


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
        self.assertEqual(consent.ASK_MODES, {"default", "acceptEdits", "plan"})
        self.assertEqual(consent.PASSWORD_MODES, {"auto", "bypassPermissions", None})  # F7: no mode → no prompt assumed

    def test_wrapper_shape(self):
        # F4: consent only for the command as a quoted heredoc fed to bash, then `echo "[exit $?]"` — a failed command
        # still exits 0, so its output reaches PostToolUse (the filter) and never PostToolUseFailure (raw)
        self.assertEqual(consent.wrap("cat x.csv"), "bash 2>&1 <<'PIIGATE'\ncat x.csv\nPIIGATE\necho \"[exit $?]\"")
        for inner in ("cat x.csv", "cat a\ncat b", "x=$(cat a)\necho \"$x\"", "exit 3", "echo PIIGATE", "cat a \\",
                      "echo 'open", ") 2>&1; exit 3; (", "PIIGATEX"):
            with self.subTest(inner=inner):
                self.assertEqual(consent.wrapped_inner(consent.wrap(inner)), inner)
        not_wrapped = [
            "cat x.csv",
            "",
            None,
            consent.wrap(""),
            consent.wrap("  \n "),
            consent.wrap("cat x.csv") + " ",
            consent.wrap("cat x.csv") + "\nexit 3",
            " " + consent.wrap("cat x.csv"),
            consent.wrap("cat x.csv").replace("'PIIGATE'", "PIIGATE"),  # an unquoted delimiter expands $(…)
            # a line that ends the heredoc early: the rest would run in the outer shell
            consent.wrap("true\nPIIGATE\ncat x.csv"),
            consent.wrap("PIIGATE"),
            consent.wrap("true\n  PIIGATE\t\ncat x.csv"),
        ]
        for command in not_wrapped:
            with self.subTest(command=command):
                self.assertIsNone(consent.wrapped_inner(command))
        self.assertNotIn("shell", sys.modules.get("piigate.consent").__dict__)  # no parser: the inner is data

    def test_key_ignores_description_and_timeout(self):
        a = consent.command_key("s", "Bash", {"command": "cat x.csv", "description": "a", "timeout": 5}, "/w")
        b = consent.command_key("s", "Bash", {"command": "cat x.csv", "description": "b"}, "/w")
        self.assertEqual(a, b)

    def test_key_differs_for_other_command_session_or_cwd(self):
        base = consent.command_key("s", "Bash", {"command": "cat x.csv"}, "/w")
        self.assertNotEqual(base, consent.command_key("s", "Bash", {"command": "cat x.csv "}, "/w"))
        self.assertNotEqual(base, consent.command_key("t", "Bash", {"command": "cat x.csv"}, "/w"))
        self.assertNotEqual(base, consent.command_key("s", "Read", {"command": "cat x.csv"}, "/w"))
        self.assertNotEqual(base, consent.command_key("s", "Bash", {"command": "cat x.csv"}, "/w2"))
        self.assertNotEqual(base, consent.command_key("s", "Bash", {"command": "cat x.csv"}, ""))

    def test_store_grant_and_pending(self):
        store = consent.Store("sess-1")
        key = consent.command_key("sess-1", "Bash", {"command": "cat x.csv"}, "/w")
        store.add_pending(key, "toolu_a")
        self.assertFalse(store.is_granted(key))
        self.assertTrue(store.promote_pending(key, "toolu_a"))
        self.assertTrue(store.is_granted(key))
        self.assertFalse(store.promote_pending(key, "toolu_a"))
        self.assertFalse(consent.Store("sess-2").is_granted(key))
        store.grant("other")
        self.assertTrue(consent.Store("sess-1").is_granted("other"))

    def test_pending_is_bound_to_the_tool_use_id(self):
        store = consent.Store("sess-id")
        store.add_pending("k", "toolu_a")
        self.assertFalse(store.promote_pending("k", "toolu_b"))  # another call with the same input
        self.assertFalse(store.promote_pending("other", "toolu_a"))  # the same id with another input
        self.assertFalse(store.is_granted("k"))
        self.assertTrue(store.promote_pending("k", "toolu_a"))
        for bad in (None, "", 5):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                store.add_pending("k2", bad)
            self.assertFalse(store.promote_pending("k2", bad))

    def test_pending_mismatch(self):
        store = consent.Store("sess-mm")
        store.add_pending("k", "toolu_a")
        self.assertTrue(store.pending_mismatch("other", "toolu_a"))
        self.assertFalse(store.pending_mismatch("k", "toolu_a"))
        self.assertFalse(store.pending_mismatch("other", "toolu_unknown"))
        self.assertFalse(store.pending_mismatch("other", None))
        self.assertTrue(store.promote_pending("k", "toolu_a"))  # unchanged by the check

    def test_hard_labels_of_the_shell_gate_are_hard(self):
        from piigate import shell_gate

        self.assertLessEqual(shell_gate.HARD_LABELS, consent.HARD)

    def test_pending_expires_with_the_file(self):
        store = consent.Store("sess-exp")
        with unittest.mock.patch("time.time", return_value=1_000_000.0):
            store.add_pending("k", "toolu_a")
            store.add_pending("k", "toolu_b")
        with unittest.mock.patch("time.time", return_value=1_000_000.0 + 23 * 3600):
            self.assertTrue(store.promote_pending("k", "toolu_a"))
        with unittest.mock.patch("time.time", return_value=1_000_000.0 + 25 * 3600):
            self.assertFalse(store.promote_pending("k", "toolu_b"))
        self.assertEqual(consent.PENDING_TTL_S, consent.FILE_TTL_S)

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
        for value in ("yes", "true", 1, 0, None, [], {}):  # F6: anything but exactly true is off
            with self.subTest(value=value):
                self.assertFalse(consent.enabled({"consent": value}))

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

    def test_purge_keeps_lock_of_existing_json(self):
        d = config.data_dir() / "consents"
        store = consent.Store("sess-lock-pair")
        store.grant("k")  # creates the .json and its .lock
        lock = d / (store.path.name + ".lock")
        self.assertTrue(lock.exists())
        stale = time.time() - 25 * 3600
        os.utime(lock, (stale, stale))
        consent.Store("sess-other")
        self.assertTrue(lock.exists())  # unlinking it would let two processes lock different inodes
        store.path.unlink()
        consent.Store("sess-other")
        self.assertFalse(lock.exists())  # orphaned and old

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

    @staticmethod
    def needs_password(run):
        """`run` for the dialog call; the `sudo -k -n true` precheck answers "a password is required" (exit 1)."""
        inner = run or unittest.mock.Mock()

        def dispatch(cmd, *a, **kw):
            if "-n" in cmd:
                return subprocess.CompletedProcess(cmd, 1)
            return inner(cmd, *a, **kw)

        return dispatch

    def run_dialog(self, run=None, which="/usr/bin/rootwhy", env=None, **kw):
        env = self.ENV if env is None else env
        sp = unittest.mock.Mock(side_effect=self.needs_password(run))
        with (
            unittest.mock.patch.dict(os.environ, env, clear=False),
            unittest.mock.patch("shutil.which", return_value=which),
            unittest.mock.patch("subprocess.run", sp),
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
            unittest.mock.patch("subprocess.run", self.needs_password(run)),
        ):
            consent.confirm_password("x" * 500)
        self.assertEqual(len(seen["reason"]), 290)
        self.assertTrue(seen["reason"].endswith("…"))

    def test_shown_is_the_argument_of_true(self):
        seen = {}

        def run(cmd, env=None, **kw):
            seen.update(cmd=cmd, env=env)
            return subprocess.CompletedProcess(cmd, 0)

        result, _ = self.run_dialog(run, shown="cat a; cat b")
        self.assertEqual(result, "granted")
        self.assertEqual(seen["cmd"], ["/usr/bin/sudo", "-k", "-A", "--", "/usr/bin/true", "cat a; cat b"])
        self.assertIn("exact command", seen["env"]["ROOTWHY_EXPLAIN"])
        result, _ = self.run_dialog(run)
        self.assertEqual(seen["cmd"], ["/usr/bin/sudo", "-k", "-A", "--", "/usr/bin/true"])

    def fake_sudo(self, nopasswd: bool) -> Path:
        """A sudo that logs each call (argv and whether SUDO_ASKPASS reached it); `-n` succeeds only for NOPASSWD."""
        folder = TMP / f"fake-sudo-{self._testMethodName}-{int(nopasswd)}"
        folder.mkdir(exist_ok=True)
        sudo = folder / "sudo"
        sudo.write_text(
            '#!/bin/sh\nprintf "%s askpass=%s\\n" "$*" "${SUDO_ASKPASS:-none}" >> "$(dirname "$0")/calls"\n'
            f'case "$2" in -n) exit {0 if nopasswd else 1};; esac\nexit 0\n'
        )
        sudo.chmod(0o755)
        return sudo

    def test_nopasswd_sudo_is_unavailable(self):
        # F5: with NOPASSWD, `sudo -k -A true` succeeds without the human — no consent can be proven
        sudo = self.fake_sudo(nopasswd=True)
        with (
            unittest.mock.patch.dict(os.environ, self.ENV),
            unittest.mock.patch("shutil.which", return_value="/usr/bin/rootwhy"),
        ):
            result = consent.confirm_password("why", sudo=str(sudo))
        self.assertEqual(result, "unavailable")
        self.assertIn("sudo needs no password", result.detail)
        calls = (sudo.parent / "calls").read_text().splitlines()
        self.assertEqual(calls, ["-k -n /usr/bin/true askpass=none"])  # the dialog was never started

    def test_password_sudo_goes_on_to_the_dialog(self):
        sudo = self.fake_sudo(nopasswd=False)
        with (
            unittest.mock.patch.dict(os.environ, self.ENV),
            unittest.mock.patch("shutil.which", return_value="/usr/bin/rootwhy"),
        ):
            result = consent.confirm_password("why", sudo=str(sudo), shown="cat x")
        self.assertEqual(result, "granted")
        self.assertEqual(result.detail, "")
        calls = (sudo.parent / "calls").read_text().splitlines()
        self.assertEqual(calls[0], "-k -n /usr/bin/true askpass=none")
        self.assertEqual(calls[1], f"-k -A -- /usr/bin/true cat x askpass={os.path.realpath('/usr/bin/rootwhy')}")

    def test_need_display_false_skips_display_check(self):
        with unittest.mock.patch.dict(os.environ):
            os.environ.pop("DISPLAY", None)
            os.environ.pop("WAYLAND_DISPLAY", None)
            with (
                unittest.mock.patch("shutil.which", return_value="/usr/bin/rootwhy"),
                unittest.mock.patch(
                    "subprocess.run", self.needs_password(lambda cmd, *a, **kw: subprocess.CompletedProcess(cmd, 0))
                ),
            ):
                self.assertEqual(consent.confirm_password("x", need_display=False), "granted")


_IDS = itertools.count(1)


def _line(**kw):
    return unittest.mock.patch.object(consent, "confirm_password", **kw)


def _rootwhy_accepts(argv: list[str]) -> bool:
    """rootwhy 3's parse_sudo_cmdline (src/modes.rs): it answers as askpass only for `sudo -k -A -- /abs/normalised …`."""
    return (
        len(argv) >= 5
        and os.path.basename(argv[0]) == "sudo"
        and argv[1:4] == ["-k", "-A", "--"]
        and argv[4].startswith("/")
        and os.path.normpath(argv[4]) == argv[4]
    )


class SudoFormTests(unittest.TestCase):
    """Every command piigate runs through sudo with the rootwhy dialog has the one form rootwhy 3 accepts (1.1.4 trial:
    `piigate system update` without `--` — "rootwhy: askpass mode is only for sudo -A", sudo failed)."""

    def test_every_builder_has_the_rootwhy_form(self):
        import cli
        from piigate import admin
        from piigate.gui import model

        for argv in (
            consent.sudo_argv("/usr/bin/true"),
            cli.admin_argv(admin.parse_ops(["consent=true"]), "x"),
            model.restore_argv("20261211-210200", ["consent=true"], "x"),
        ):
            self.assertTrue(_rootwhy_accepts(argv), argv)

    def test_run_privileged_refuses_another_form(self):
        with self.assertRaises(ValueError):
            consent.run_privileged(["/usr/bin/sudo", "-k", "-A", "/usr/bin/true"], "x", {})

    def test_no_command_line_built_by_hand(self):
        """`-k -A` is spelled only in consent.SUDO_FLAGS; everything else calls consent.sudo_argv."""
        hits = [
            f"{p.relative_to(ROOT)}:{n}"
            for p in sorted((ROOT / "lib").rglob("*.py"))
            for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
            if '"-k", "-A"' in line and not line.startswith("SUDO_FLAGS")
        ]
        self.assertEqual(hits, [])


class ConsentWorld(unittest.TestCase):
    """A synthetic directory tree, a user config and request builders shared by the gate and filter tests."""

    def setUp(self):
        self.root = TMP / f"world-{self._testMethodName}"
        shutil.rmtree(self.root, ignore_errors=True)
        (self.root / "work" / ".claude").mkdir(parents=True)
        (self.root / "sens").mkdir()
        (self.root / "sens" / "people.csv").write_text("dummy\n", encoding="utf-8")
        self.user_config = Path(os.environ["PIIGATE_CONFIG_DIR"]) / "config.json"
        self.user_config.parent.mkdir(parents=True, exist_ok=True)
        self.write_user({})
        shutil.rmtree(config.data_dir() / "consents", ignore_errors=True)
        self.n = 0

    def tearDown(self):
        self.user_config.unlink(missing_ok=True)

    def write_user(self, extra: dict) -> None:
        cfg = {"sources": {"directories": [str(self.root / "sens")], "only_phi_projects": False}, **extra}
        self.user_config.write_text(json.dumps(cfg), encoding="utf-8")

    def data(self, command=None, mode="default", session="s-1", tool="Bash", tool_input=None, cwd=None, wrap=True, **extra):
        """One call as the hook sees it; every call gets its own `tool_use_id` (pass `tool_use_id=None` to drop it).
        A Bash `command` is put in the consent wrapper (`consent.wrap`) unless `wrap=False`."""
        if tool == "Bash" and tool_input is None and wrap and command is not None:
            command = consent.wrap(command)
        d = {
            "tool_name": tool,
            "tool_input": tool_input if tool_input is not None else {"command": command},
            "cwd": str(cwd or self.root / "work"),
            "permission_mode": mode,
            "tool_use_id": f"toolu_{next(_IDS)}",
            **extra,
        }
        if d["tool_use_id"] is None:
            del d["tool_use_id"]
        if session is not None:
            d["session_id"] = session
        return d

    def key(self, session: str, tool: str, tool_input: dict, cwd=None) -> str:
        return consent.command_key(session, tool, tool_input, str(cwd or self.root / "work"))

    @property
    def read_cmd(self) -> str:
        return f"cat {self.root}/sens/people.csv"

    def decision(self, out) -> str | None:
        return None if out is None else out["hookSpecificOutput"]["permissionDecision"]


class GateConsentTests(ConsentWorld):
    """`hook.gate` turns a denial with an ordinary label into a question to the human (synthetic data, dialog faked)."""

    def test_the_command_is_denied_without_consent_setup(self):
        out = hook_module.gate(self.data(self.read_cmd, mode="dontAsk"))
        self.assertEqual(self.decision(out), "deny")

    def test_ask_in_default_modes(self):
        for mode in ("default", "acceptEdits", "plan"):
            with self.subTest(mode=mode), _line() as dialog:
                out = hook_module.gate(self.data(self.read_cmd, mode=mode, session=f"s-ask-{mode}"))
                self.assertEqual(self.decision(out), "ask")
                reason = out["hookSpecificOutput"]["permissionDecisionReason"]
                self.assertIn("piigate", reason)
                self.assertIn("pseudonym", reason)
                dialog.assert_not_called()

    def test_pending_refused_retry_asks_again(self):
        data = self.data(self.read_cmd)
        self.assertEqual(self.decision(hook_module.gate(data)), "ask")
        # the human refused: no PostToolUse promotion; an identical retry must ask again, never pass
        self.assertEqual(self.decision(hook_module.gate(data)), "ask")
        key = self.key("s-1", "Bash", {"command": consent.wrap(self.read_cmd)})
        self.assertFalse(consent.Store("s-1").is_granted(key))

    def test_refusal_then_retry_with_a_new_id_asks_again(self):
        first = self.data(self.read_cmd, session="s-retry")
        self.assertEqual(self.decision(hook_module.gate(first)), "ask")
        retry = self.data(self.read_cmd, session="s-retry")
        self.assertNotEqual(first["tool_use_id"], retry["tool_use_id"])
        self.assertEqual(self.decision(hook_module.gate(retry)), "ask")
        self.assertFalse(consent.Store("s-retry").is_granted(self.key("s-retry", "Bash", {"command": consent.wrap(self.read_cmd)})))

    def test_ask_without_tool_use_id_denies(self):
        for mode in ("default", "acceptEdits", "plan"):
            with self.subTest(mode=mode), _line() as dialog:
                out = hook_module.gate(self.data(self.read_cmd, mode=mode, session="s-noid", tool_use_id=None))
                self.assertEqual(self.decision(out), "deny")
                dialog.assert_not_called()
        self.assertEqual(consent.Store("s-noid")._read()["pending"], {})

    def test_other_cwd_asks_again(self):
        other = self.root / "other"
        other.mkdir()
        with _line(return_value="granted") as dialog:
            self.assertIsNone(hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-cwd")))
            self.assertIsNone(hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-cwd")))
            self.assertEqual(dialog.call_count, 1)
            self.assertIsNone(hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-cwd", cwd=other)))
            self.assertEqual(dialog.call_count, 2)
        self.assertEqual(self.decision(hook_module.gate(self.data(self.read_cmd, session="s-cwd2"))), "ask")
        key = self.key("s-cwd2", "Bash", {"command": consent.wrap(self.read_cmd)})
        consent.Store("s-cwd2").grant(key)
        self.assertIsNone(hook_module.gate(self.data(self.read_cmd, session="s-cwd2")))
        self.assertEqual(self.decision(hook_module.gate(self.data(self.read_cmd, session="s-cwd2", cwd=other))), "ask")

    def test_unwrapped_bash_is_denied_with_the_wrapped_form(self):
        for mode in ("default", "auto"):
            with self.subTest(mode=mode), _line(return_value="granted") as dialog:
                out = hook_module.gate(self.data(self.read_cmd, mode=mode, session="s-nw", wrap=False))
                self.assertEqual(self.decision(out), "deny")
                reason = out["hookSpecificOutput"]["permissionDecisionReason"]
                hint = reason.split(hook_module.WRAP_HINT, 1)[1]
                self.assertEqual(hint, consent.wrap(self.read_cmd))  # the heredoc form, exactly
                self.assertTrue(hint.startswith("bash 2>&1 <<'PIIGATE'\n"))
                dialog.assert_not_called()
        self.assertEqual(consent.Store("s-nw")._read(), {"granted": [], "pending": {}})

    def test_wrapped_bash_asks_or_opens_the_window(self):
        wrapped = consent.wrap(self.read_cmd)
        out = hook_module.gate(self.data(wrapped, session="s-w1", wrap=False))
        self.assertEqual(self.decision(out), "ask")
        with _line(return_value="granted") as dialog:
            self.assertIsNone(hook_module.gate(self.data(wrapped, mode="auto", session="s-w2", wrap=False)))
            self.assertEqual(dialog.call_args.kwargs["shown"], wrapped.replace("\n", "\n  "))

    def test_wrapped_harmless_inner_is_allowed(self):
        for mode in ("default", "auto", "dontAsk"):
            with self.subTest(mode=mode), _line() as dialog:
                self.assertIsNone(hook_module.gate(self.data("echo hello; ls -la", mode=mode, session="s-ok")))
                dialog.assert_not_called()

    def test_delimiter_line_in_the_inner_is_not_the_wrapper(self):
        # the heredoc would end at that line and the rest would run in the outer shell: no consent, no hint
        for inner in (f"true\nPIIGATE\n{self.read_cmd}", f"{self.read_cmd}\n PIIGATE"):
            for mode in ("default", "auto"):
                with self.subTest(inner=inner, mode=mode), _line(return_value="granted") as dialog:
                    out = hook_module.gate(self.data(inner, mode=mode, session="s-brk"))
                    self.assertEqual(self.decision(out), "deny")
                    self.assertNotIn(hook_module.WRAP_HINT, out["hookSpecificOutput"]["permissionDecisionReason"])
                    dialog.assert_not_called()
        self.assertEqual(consent.Store("s-brk")._read(), {"granted": [], "pending": {}})

    def test_unwrapped_hint_only_when_plain(self):
        command = self.read_cmd + " #" + "y" * 900
        out = hook_module.gate(self.data(command, mode="auto", session="s-nwp", wrap=False))
        self.assertEqual(self.decision(out), "deny")
        self.assertNotIn(hook_module.WRAP_HINT, out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_hard_label_inside_the_wrapper_stays_hard(self):
        data_dir = config.data_dir()
        for command in (f"cat {data_dir}/map.sqlite", f"cat {data_dir}/consents/x.json", "piigate reverse x"):
            for mode in ("default", "auto"):
                with self.subTest(command=command, mode=mode), _line(return_value="granted") as dialog:
                    out = hook_module.gate(self.data(command, mode=mode, session="s-hw"))
                    self.assertEqual(self.decision(out), "deny")
                    self.assertNotIn(hook_module.WRAP_HINT, out["hookSpecificOutput"]["permissionDecisionReason"])
                    dialog.assert_not_called()
        out = hook_module.gate(self.data(f"cat {data_dir}/map.sqlite", session="s-hw2", wrap=False))
        self.assertNotIn(hook_module.WRAP_HINT, out["hookSpecificOutput"]["permissionDecisionReason"])  # hard: no hint

    def test_the_inner_decision_counts(self):
        # a full-line denial that is not hard gives way to the decision on the inner command alone
        soft = gate.Reason("full line", "stdin-interpreter")
        with unittest.mock.patch.object(gate.Gate, "decision", side_effect=[soft, None]) as decision:
            self.assertIsNone(hook_module.gate(self.data("echo hi", session="s-in")))
        self.assertEqual(decision.call_args_list[1].args, ("Bash", {"command": "echo hi"}))
        hard = gate.Reason("full line", "filter-files")
        with unittest.mock.patch.object(gate.Gate, "decision", side_effect=[hard, None]) as decision:
            self.assertEqual(self.decision(hook_module.gate(self.data("echo hi", session="s-in"))), "deny")
        self.assertEqual(decision.call_count, 1)  # a hard full-line denial stands: the inner is not even judged

    def test_bash_with_other_input_keys_gets_the_plain_denial(self):
        # F3: a background call returns its output later (BashOutput, the task file), past the filter; only a plain
        # foreground command (command, description, timeout) may be consented
        for extra in ({"run_in_background": True}, {"run_in_background": False}, {"dangerouslyDisableSandbox": True}, {"x": 1}):
            for mode in ("default", "auto"):
                with self.subTest(extra=extra, mode=mode), _line(return_value="granted") as dialog:
                    tool_input = {"command": self.read_cmd, **extra}
                    out = hook_module.gate(self.data(tool_input=tool_input, mode=mode, session="s-bg"))
                    self.assertEqual(self.decision(out), "deny")
                    self.assertNotIn("Consent", out["hookSpecificOutput"]["permissionDecisionReason"])
                    dialog.assert_not_called()
        self.assertEqual(consent.Store("s-bg")._read(), {"granted": [], "pending": {}})
        plain = {"command": consent.wrap(self.read_cmd), "description": "d", "timeout": 5}
        self.assertEqual(self.decision(hook_module.gate(self.data(tool_input=plain, session="s-bg2"))), "ask")

    def test_password_in_auto_and_bypass(self):
        for mode in ("auto", "bypassPermissions"):
            with self.subTest(mode=mode), _line(return_value="granted") as dialog:
                self.assertIsNone(hook_module.gate(self.data(self.read_cmd, mode=mode, session=f"s-pw-{mode}")))
                dialog.assert_called_once()
                self.assertTrue(dialog.call_args.kwargs.get("need_display", True))
                self.assertLessEqual(len(dialog.call_args.args[0]), 290)
            for result in ("refused", "cancelled", "unavailable"):
                with self.subTest(mode=mode, result=result), _line(return_value=result):
                    out = hook_module.gate(self.data(self.read_cmd, mode=mode, session=f"s-pw-{mode}-{result}"))
                    self.assertEqual(self.decision(out), "deny")
                    self.assertIn(f"Consent: {result}.", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_nopasswd_denial_says_why(self):
        nopasswd = consent.Outcome("unavailable", consent.NOPASSWD)
        for mode in ("auto", "bypassPermissions"):
            with self.subTest(mode=mode), _line(return_value=nopasswd):
                out = hook_module.gate(self.data(self.read_cmd, mode=mode, session=f"s-np-{mode}"))
                self.assertEqual(self.decision(out), "deny")
                reason = out["hookSpecificOutput"]["permissionDecisionReason"]
                self.assertIn("Consent: unavailable", reason)
                self.assertIn("sudo needs no password here", reason)

    def test_dialog_exception_denies(self):
        with _line(side_effect=OSError("boom")):
            out = hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-exc"))
        self.assertEqual(self.decision(out), "deny")
        with unittest.mock.patch.object(consent, "Store", side_effect=OSError("boom")):
            for mode in ("default", "auto"):
                out = hook_module.gate(self.data(self.read_cmd, mode=mode, session="s-exc2"))
                self.assertEqual(self.decision(out), "deny")

    def test_dont_ask_and_unknown_mode_deny(self):
        for mode in ("dontAsk", "something-new"):
            with self.subTest(mode=mode), _line() as dialog:
                self.assertEqual(self.decision(hook_module.gate(self.data(self.read_cmd, mode=mode))), "deny")
                dialog.assert_not_called()

    def test_missing_session_id_denies(self):
        for mode in ("default", "auto"):
            with self.subTest(mode=mode), _line() as dialog:
                out = hook_module.gate(self.data(self.read_cmd, mode=mode, session=None))
                self.assertEqual(self.decision(out), "deny")
                dialog.assert_not_called()

    def test_granted_reused_without_dialog(self):
        with _line(return_value="granted") as dialog:
            self.assertIsNone(hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-reuse")))
            self.assertIsNone(hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-reuse")))
            dialog.assert_called_once()
            # another command in the same session asks again
            self.assertIsNone(hook_module.gate(self.data(self.read_cmd + " ", mode="auto", session="s-reuse")))
            self.assertEqual(dialog.call_count, 2)

    def test_granted_is_valid_in_ask_modes_too(self):
        key = self.key("s-g", "Bash", {"command": consent.wrap(self.read_cmd)})
        consent.Store("s-g").grant(key)
        self.assertIsNone(hook_module.gate(self.data(self.read_cmd, session="s-g")))

    def test_other_session_asks_again(self):
        with _line(return_value="granted") as dialog:
            self.assertIsNone(hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-a")))
            self.assertIsNone(hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-b")))
            self.assertEqual(dialog.call_count, 2)

    def test_file_tools_ask_and_dialog(self):
        path = str(self.root / "sens" / "people.csv")
        for tool, tool_input in (("Read", {"file_path": path}),):
            with self.subTest(tool=tool):
                with _line() as dialog:
                    out = hook_module.gate(self.data(tool=tool, tool_input=tool_input, session=f"s-ft-{tool}"))
                    self.assertEqual(self.decision(out), "ask")
                    dialog.assert_not_called()
                with _line(return_value="granted") as dialog:
                    out = hook_module.gate(self.data(tool=tool, tool_input=tool_input, mode="auto", session=f"s-ft2-{tool}"))
                    self.assertIsNone(out)
                    dialog.assert_called_once()

    def test_tools_whose_output_is_not_filtered_never_get_consent(self):
        path = str(self.root / "sens" / "people.csv")
        cases = [
            ("Edit", {"file_path": path, "old_string": "a", "new_string": "b"}),
            ("Write", {"file_path": path, "content": "x"}),
            ("NotebookEdit", {"notebook_path": path, "new_source": "x"}),
            ("Glob", {"pattern": "*.csv", "path": str(self.root / "sens")}),
        ]
        for tool, tool_input in cases:
            for mode in ("default", "auto"):
                with self.subTest(tool=tool, mode=mode), _line() as dialog:
                    out = hook_module.gate(self.data(tool=tool, tool_input=tool_input, mode=mode, session="s-nf"))
                    # Edit and NotebookEdit are denied as before; the gate does not judge Write and Glob at all
                    self.assertEqual(self.decision(out), "deny" if tool in ("Edit", "NotebookEdit") else None)
                    dialog.assert_not_called()

    def test_filter_files_stay_hard_for_file_tools(self):
        data_dir = str(config.data_dir())
        cases = [
            ("Read", {"file_path": f"{data_dir}/map.sqlite"}),
            ("Read", {"file_path": data_dir}),
            ("Grep", {"pattern": "x", "path": data_dir}),
            ("Glob", {"pattern": "**/piigate/map.sqlite"}),
            ("Grep", {"pattern": "x", "glob": "**/piigate/map.sqlite"}),
        ]
        for tool, tool_input in cases:
            for mode in ("default", "auto"):
                with self.subTest(tool=tool, tool_input=tool_input, mode=mode), _line() as dialog:
                    out = hook_module.gate(self.data(tool=tool, tool_input=tool_input, mode=mode, session="s-fh"))
                    self.assertEqual(self.decision(out), "deny")
                    dialog.assert_not_called()

    def test_project_error_denial_stays_hard(self):
        (self.root / "work" / ".claude" / "piigate.json").write_text(json.dumps({"consent": "yes"}), encoding="utf-8")
        gate_obj = gate.Gate(config.load(str(self.root / "work")), str(self.root / "work"))
        reason = gate_obj.decision("Read", {"file_path": str(self.root / "work" / "x.txt")})
        self.assertIsNotNone(reason)
        self.assertTrue(consent.is_hard(reason))

    def test_every_reason_label_is_classified(self):
        readable = {
            "sensitive-dir", "unfiltered-tool", "unfiltered-option", "data-file", "written-data-file", "too-many-files",
            "ssh-query", "cd-too-many", "seeding-file", "too-many-values", "checksum-check", "glob-loop-writes",
            "stdin-receiver", "db-load",
        }
        labels = set(shadow.REASON_LABELS)
        for group_a, group_b in ((consent.HARD, consent.OPAQUE), (consent.HARD, readable), (consent.OPAQUE, readable)):
            self.assertFalse(group_a & group_b)
        self.assertEqual(labels, (consent.HARD & labels) | consent.OPAQUE | readable, "a new label: classify it")
        self.assertTrue(consent.OPAQUE <= labels)
        for label in readable:
            self.assertFalse(consent.is_opaque(gate.Reason("x", label)), label)
        for label in consent.OPAQUE:
            self.assertTrue(consent.is_opaque(gate.Reason("x", label)), label)
        self.assertTrue(consent.is_opaque(gate.Reason("x", "brand-new-label")))

    def test_ask_note_is_honest_about_what_is_filtered(self):
        out = hook_module.gate(self.data(self.read_cmd, session="s-honest"))
        text = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertIn("only what comes back to Claude is filtered", text)
        self.assertIn("is not", text)
        self.assertNotIn("still goes through", text)

    def test_opaque_forced_warning(self):
        with unittest.mock.patch.object(consent, "is_opaque", return_value=True), _line(return_value="refused") as dialog:
            out = hook_module.gate(self.data(self.read_cmd, mode="plan", session="s-op2"))
            self.assertTrue(out["hookSpecificOutput"]["permissionDecisionReason"].startswith("WARNING: piigate cannot tell"))
            hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-op3"))
        self.assertTrue(dialog.call_args.args[0].startswith("WARNING: piigate cannot tell"))
        self.assertLessEqual(len(dialog.call_args.args[0]), 290)

    def password_gate(self, command=None, tool="Bash", tool_input=None, **extra):
        if tool_input is None:
            tool_input = {"command": consent.wrap(command), **extra}
        with _line(return_value="granted") as dialog:
            out = hook_module.gate(self.data(tool=tool, tool_input=tool_input, mode="auto", session=f"s-{self.n}"))
        self.n += 1
        return out, dialog

    def assert_not_plain(self, out, dialog):
        self.assertEqual(self.decision(out), "deny")
        self.assertIn("cannot be shown plainly in the consent window", out["hookSpecificOutput"]["permissionDecisionReason"])
        dialog.assert_not_called()

    def test_password_dialog_shows_the_whole_command(self):
        command = self.read_cmd + " # " + "y" * 30 + " end\nnext\tline"
        out, dialog = self.password_gate(command)
        self.assertIsNone(out)
        shown = dialog.call_args.kwargs["shown"]
        # the whole wrapped command; continuation lines indented, nothing else changed
        self.assertEqual(shown, consent.wrap(command).replace("\n", "\n  "))
        self.assertNotIn("y" * 30, dialog.call_args.args[0])
        self.assertIn("(the command below: 5 lines, %d characters)" % len(shown), dialog.call_args.args[0])
        self.assertLessEqual(len(dialog.call_args.args[0]), 290)

    def test_padding_with_newlines_is_denied(self):
        self.assert_not_plain(*self.password_gate(self.read_cmd + "\n" * 200 + "echo tail"))

    def test_blank_lines_are_denied(self):
        for command in (
            self.read_cmd + "\n\t \n\t \n  # x",  # two whitespace-only lines
            self.read_cmd + "\n" * 13 + "echo tail",  # within the line limit
            self.read_cmd + "\n\n\n# x",
            "\n" + self.read_cmd,  # starts with a blank line
            " \t\n" + self.read_cmd,
            self.read_cmd + "\n",  # ends with a blank line
            self.read_cmd + "\n \t",
        ):
            with self.subTest(command=command):
                self.assert_not_plain(*self.password_gate(command))
        out, dialog = self.password_gate(self.read_cmd + "\n\n# x")  # one blank line between is fine
        self.assertIsNone(out)
        dialog.assert_called_once()
        self.assertFalse(hook_module._plainly_shown("a\n  \n\t\nb"))
        self.assertFalse(hook_module._plainly_shown("\na"))
        self.assertFalse(hook_module._plainly_shown("a\n "))
        self.assertTrue(hook_module._plainly_shown("a\n\nb"))

    def test_blank_run_limit(self):
        self.assert_not_plain(*self.password_gate(self.read_cmd + " " * 9 + "# x"))
        out, dialog = self.password_gate(self.read_cmd + " " * 8 + "# x")
        self.assertIsNone(out)
        dialog.assert_called_once()

    def test_only_plain_characters_are_shown(self):
        for ch in ("\r", "\x1b", "\x00", "\x7f", "\u202e", "\u200b", "\u2028", "\u2800", "\u3164", "\u115f", "\uffa0",
                   "\ufe0f", "\u00a0", "\u00d7"):
            with self.subTest(ch=repr(ch)):
                self.assert_not_plain(*self.password_gate(self.read_cmd + f" #{ch}x"))
        self.assert_not_plain(*self.password_gate(self.read_cmd + " #e\u0301"))  # a combining mark after a letter

    def test_confusable_letters_are_denied(self):
        # click letters look like | and !, dotless i like i, U+0196 like l; kra, long s and 'n pass for k, f and 'n
        for ch in ("ǀ", "ǁ", "ǂ", "ǃ", "ı", "Ɩ", "ĸ", "ſ", "ŉ", "ƀ",
                   "÷"):
            with self.subTest(ch=repr(ch)):
                self.assert_not_plain(*self.password_gate(self.read_cmd + f" #{ch}x"))

    def test_latin_diacritics_are_shown(self):
        command = self.read_cmd + " # zażółć gęślą jaźń ZAŻÓŁĆ GĘŚLĄ JAŹŃ äöüß éèç"
        out, dialog = self.password_gate(command)
        self.assertIsNone(out)
        self.assertEqual(dialog.call_args.kwargs["shown"], consent.wrap(command).replace("\n", "\n  "))

    def test_line_and_length_limits(self):
        def fits(command):
            out, dialog = self.password_gate(command)
            return out is None and dialog.called

        # the wrapper takes three of the 15 lines and indents every line of the command by two
        lines12 = "\n".join([self.read_cmd] + ["#"] * 11)
        self.assertTrue(fits(lines12))
        out, dialog = self.password_gate(lines12)
        self.assertIn("15 lines", dialog.call_args.args[0])
        self.assert_not_plain(*self.password_gate("\n".join([self.read_cmd] + ["#"] * 12)))
        exact = self.read_cmd + " #" + "a" * (198 - len(self.read_cmd) - 2)  # one line of exactly 200 once indented
        self.assertEqual(len(exact), 198)
        self.assertTrue(fits(exact))
        self.assert_not_plain(*self.password_gate(exact + "a"))

        def shown_len(command):
            return len(hook_module._shown("Bash", {"command": consent.wrap(command)}))

        total800 = self.read_cmd
        while 800 - shown_len(total800) > 150:
            total800 += "\n" + "#" * 100
        total800 += "\n" + "#" * (800 - shown_len(total800) - 3)
        self.assertEqual(shown_len(total800), 800)  # the limit counts the wrapper and the indentation too
        self.assertLessEqual(len(total800.split("\n")[-1]), 198)
        self.assertTrue(fits(total800))
        self.assert_not_plain(*self.password_gate(total800 + "#"))

    @property
    def sens_file(self) -> str:
        return str(self.root / "sens" / "people.csv")

    def test_every_input_key_is_shown_except_description_and_timeout(self):
        # Bash takes no other keys (F3); Read, Grep and MCP tools may: every one of them is shown
        tool_input = {
            "file_path": self.sens_file, "run_in_background": True, "dangerouslyDisableSandbox": False,
            "description": "DESCRX", "timeout": 1234,
        }
        out, dialog = self.password_gate(tool="Read", tool_input=tool_input)
        self.assertIsNone(out)
        shown = dialog.call_args.kwargs["shown"]
        self.assertTrue(shown.startswith(f"Read {self.sens_file}"))
        self.assertIn("\nrun_in_background (bool): true", shown)
        self.assertIn("\ndangerouslyDisableSandbox (bool): false", shown)
        self.assertNotIn("DESCRX", shown)
        self.assertNotIn("1234", shown)
        self.assertLess(shown.index("dangerouslyDisableSandbox"), shown.index("run_in_background"))  # sorted

    def test_forged_key_lines_are_indented(self):
        command = self.read_cmd + "\nrun_in_background: False"
        out, dialog = self.password_gate(command)
        self.assertIsNone(out)
        lines = dialog.call_args.kwargs["shown"].split("\n")
        self.assertIn("  run_in_background: False", lines)  # the forged text only indented
        self.assertNotIn("run_in_background: False", lines)
        lines = hook_module._shown("Bash", {"command": command, "run_in_background": True}).split("\n")
        self.assertIn("  run_in_background: False", lines)  # the forged text only indented
        self.assertNotIn("run_in_background: False", lines)
        self.assertIn("run_in_background (bool): true", lines)  # the real key at column 0
        shown = hook_module._shown("Write", {"file_path": "/p/x", "content": "a\nfile_path: /etc/passwd"})
        self.assertEqual(shown, "Write /p/x\ncontent:\n  a\n  file_path: /etc/passwd")
        shown = hook_module._shown("Write", {"file_path": "/p/x\nmode: safe", "content": "a"})
        self.assertEqual(shown, "Write /p/x\n  mode: safe\ncontent: a")
        for key in ("a\nb", "a b", "a:b", "", "a (bool)"):  # only plain identifiers can be keys
            with self.subTest(key=key):
                self.assertIsNone(hook_module._shown("Bash", {"command": "x", key: "y"}))

    def test_non_string_values_carry_their_type(self):
        def field(value):
            return hook_module._shown("Bash", {"command": "x", "k": value}).split("\n", 1)[1]

        self.assertEqual(field(1), "k (number): 1")
        self.assertEqual(field("1"), "k: 1")
        self.assertEqual(field(1.5), "k (number): 1.5")
        self.assertEqual(field(True), "k (bool): true")
        self.assertEqual(field("True"), "k: True")
        self.assertEqual(field("true"), "k: true")
        self.assertEqual(field(None), "k (null): null")
        self.assertEqual(field("null"), "k: null")
        self.assertEqual(len({field(v) for v in (1, "1", True, "True", "true", None, "null", "None")}), 8)

    def test_edit_and_notebook_fields_are_shown(self):
        path = str(self.root / "sens" / "people.csv")
        shown = hook_module._shown(
            "Edit", {"file_path": path, "old_string": "OLDTEXT", "new_string": "NEWTEXT", "replace_all": True}
        )
        self.assertTrue(shown.startswith(f"Edit {path}"))
        for needle in ("old_string: OLDTEXT", "new_string: NEWTEXT", "replace_all (bool): true"):
            self.assertIn(needle, shown)
        shown = hook_module._shown("NotebookEdit", {"notebook_path": "/p/n", "new_source": "SRC", "edit_mode": "delete", "cell_id": "c1"})
        for needle in ("NotebookEdit /p/n", "new_source: SRC", "edit_mode: delete", "cell_id: c1"):
            self.assertIn(needle, shown)
        shown = hook_module._shown("Write", {"file_path": "/p/x", "content": "line1\nline2"})
        self.assertIn("content:\n  line1\n  line2", shown)

    def test_non_scalar_field_is_denied(self):
        for value in ({"a": 1}, ["x"]):
            with self.subTest(value=value):
                self.assert_not_plain(*self.password_gate(tool="Read", tool_input={"file_path": self.sens_file, "extra": value}))
        self.assertIsNone(hook_module._shown("Bash", {"command": "x", "k": [1]}))

    def test_description_counts(self):
        out, dialog = self.password_gate(self.read_cmd)
        shown = dialog.call_args.kwargs["shown"]
        self.assertIn("(the command below: 4 lines, %d characters)" % len(shown), dialog.call_args.args[0])

    def test_ask_text_has_no_control_characters_and_is_short(self):
        command = self.read_cmd + " \x00\x1b[31m" + "x" * 400
        out = hook_module.gate(self.data(command, session="s-desc2"))
        text = out["hookSpecificOutput"]["permissionDecisionReason"]
        self.assertFalse(any(ord(c) < 32 and c != "\n" for c in text), repr(text))
        self.assertNotIn("x" * 160, text)

    def hard_commands(self) -> list[str]:
        data = config.data_dir()
        return [
            f"cat {data}/map.sqlite",
            "piigate reverse x",
            "piigate project approve",
        ]

    def test_hard_never_asks(self):
        for mode in ("default", "acceptEdits", "plan", "auto", "bypassPermissions", "dontAsk"):
            for command in self.hard_commands():
                with self.subTest(mode=mode, command=command), _line() as dialog:
                    out = hook_module.gate(self.data(command, mode=mode, session="s-hard"))
                    self.assertEqual(self.decision(out), "deny")
                    dialog.assert_not_called()

    def test_agent_cannot_write_consent_store(self):
        store = config.data_dir() / "consents"
        gate_obj = gate.Gate(config.load(str(self.root / "work")), str(self.root / "work"))
        cases = [
            ("Bash", {"command": f"echo {{}} > {store}/a.json"}),
            ("Bash", {"command": f"cp x {store}/a.json"}),
            ("Bash", {"command": f"ln -s x {store}/a.json"}),
            ("Bash", {"command": f"ln -s {store} link && echo {{}} > link/a.json"}),
            ("Write", {"file_path": f"{store}/a.json", "content": "{}"}),
            ("Edit", {"file_path": f"{store}/a.json", "old_string": "a", "new_string": "b"}),
        ]
        for tool, tool_input in cases:
            with self.subTest(tool=tool, tool_input=tool_input), _line() as dialog:
                reason = gate_obj.decision(tool, tool_input)
                self.assertIsNotNone(reason)
                self.assertTrue(consent.is_hard(reason), getattr(reason, "label", None))
                for mode in ("default", "auto"):
                    out = hook_module.gate(self.data(tool=tool, tool_input=tool_input, mode=mode, session="s-store"))
                    self.assertEqual(self.decision(out), "deny")
                dialog.assert_not_called()

    def test_mixed_line_with_hard_source(self):
        command = f"cat {self.root}/sens/people.csv; cat {config.data_dir()}/map.sqlite"
        gate_obj = gate.Gate(config.load(str(self.root / "work")), str(self.root / "work"))
        reason = gate_obj.decision("Bash", {"command": command})
        self.assertTrue(consent.is_hard(reason), getattr(reason, "label", None))
        with _line() as dialog:
            for mode in ("default", "auto"):
                out = hook_module.gate(self.data(command, mode=mode, session="s-mixed"))
                self.assertEqual(self.decision(out), "deny")
            dialog.assert_not_called()

    def test_project_can_disable_consent(self):
        project_file = self.root / "work" / ".claude" / "piigate.json"
        project_file.write_text(json.dumps({"consent": False}), encoding="utf-8")
        with _line() as dialog:
            for mode in ("default", "auto"):
                out = hook_module.gate(self.data(self.read_cmd, mode=mode, session="s-proj"))
                self.assertEqual(self.decision(out), "deny")
            dialog.assert_not_called()

    def test_project_cannot_enable_consent(self):
        self.write_user({"consent": False})
        (self.root / "work" / ".claude" / "piigate.json").write_text(json.dumps({"consent": True}), encoding="utf-8")
        with _line() as dialog:
            for mode in ("default", "auto"):
                out = hook_module.gate(self.data(self.read_cmd, mode=mode, session="s-proj2"))
                self.assertEqual(self.decision(out), "deny")
            dialog.assert_not_called()

    def test_missing_mode_takes_the_password_path(self):
        data = self.data(self.read_cmd, session="s-nomode")
        del data["permission_mode"]
        with _line(return_value="refused") as dialog:
            out = hook_module.gate(data)
        self.assertEqual(self.decision(out), "deny")
        dialog.assert_called_once()

    def test_user_config_consent_not_exactly_true_is_off(self):
        for value in ("yes", 1):
            with self.subTest(value=value), _line() as dialog:
                self.write_user({"consent": value})
                self.assertEqual(self.decision(hook_module.gate(self.data(self.read_cmd, session="s-cfg"))), "deny")
                self.assertEqual(self.decision(hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-cfg"))), "deny")
                dialog.assert_not_called()

    def test_user_config_disables_consent(self):
        self.write_user({"consent": False})
        self.assertEqual(self.decision(hook_module.gate(self.data(self.read_cmd))), "deny")

    def test_project_consent_must_be_bool(self):
        (self.root / "work" / ".claude" / "piigate.json").write_text(json.dumps({"consent": "yes"}), encoding="utf-8")
        cfg = config.load(str(self.root / "work"))
        self.assertIn("consent", cfg["project"]["error"])
        with _line() as dialog:
            out = hook_module.gate(self.data(self.read_cmd, mode="auto", session="s-proj3"))
            self.assertEqual(self.decision(out), "deny")
            dialog.assert_not_called()
        self.assertIn("consent", out["hookSpecificOutput"]["permissionDecisionReason"])

    def test_default_config_enables_consent(self):
        self.assertTrue(json.loads((ROOT / "config.json").read_text(encoding="utf-8"))["consent"])
        hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
        gate_hook = hooks["hooks"]["PreToolUse"][0]["hooks"][0]
        self.assertEqual(gate_hook["timeout"], 150)
        self.assertEqual(gate_hook["onFailure"], "block")

    def test_gate_time_limit_fits_the_dialog(self):
        # F2: hooks/run.bash kills the gate after its limit; it must outlast the precheck and the password window and still
        # answer before Claude Code's own PreToolUse timeout
        import re

        run_sh = (ROOT / "hooks" / "run.bash").read_text(encoding="utf-8")
        limit = int(re.search(r"\[\[ \$mode == gate \]\] && limit=(\d+)", run_sh).group(1))
        hooks = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
        hook_timeout = hooks["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"]
        self.assertGreater(limit, consent.DIALOG_TIMEOUT_S + consent.PRECHECK_TIMEOUT_S)
        self.assertLess(limit, hook_timeout)


PRESIDIO_URL = os.environ.get("PIIGATE_PRESIDIO_URL", "http://127.0.0.1:8719")
ENGINE_UP = {"engine": {"mode": "container", "container_url": PRESIDIO_URL}}
ENGINE_DOWN = {"engine": {"mode": "container", "container_url": "http://127.0.0.1:9", "timeout_s": 2}}


def presidio_running() -> bool:
    from piigate import engines

    return engines.presidio_health(config.load(), timeout_s=150).startswith("running")


def leaks(text: str) -> list[str]:
    return [v for v in dt.values() if v in text]


class OutputConsentTests(ConsentWorld):
    """`hook.output_filter`: the output of a call that went through on consent always passes the full filter."""

    PATIENT = dt.PATIENTS[0]

    def setUp(self):
        super().setUp()
        p = self.PATIENT
        self.record = f"{p['first_name']} {p['surname']}, {p['address']}, PESEL {p['pesel']}, {p['email']}"
        self.write_user(ENGINE_UP)

    def post(self, data, response):
        return hook_module.output_filter({**data, "tool_response": response})

    def bash_response(self, text=None):
        return {"stdout": text if text is not None else self.record, "stderr": "", "interrupted": False}

    def shown(self, out) -> str:
        return json.dumps(out["hookSpecificOutput"]["updatedToolOutput"], ensure_ascii=False)

    def ask(self, data):
        self.assertEqual(self.decision(hook_module.gate(data)), "ask")

    def test_ask_then_post_tool_use_filters_output(self):
        if not presidio_running():
            self.skipTest("Presidio is not running")
        data = self.data(self.read_cmd, session="s-out-1")
        self.ask(data)
        out = self.post(data, self.bash_response())
        text = self.shown(out)
        self.assertEqual(leaks(text), [])
        self.assertRegex(text, r"[A-Z]+_\d+")  # pseudonyms appear
        self.assertNotIn("Output hidden", text)
        # the grant was promoted: a repeated call is allowed and its output filtered too
        self.assertIsNone(hook_module.gate(data))
        self.assertEqual(leaks(self.shown(self.post(data, self.bash_response()))), [])

    def test_consented_output_hidden_when_engine_down(self):
        self.write_user(ENGINE_DOWN)
        data = self.data(self.read_cmd, session="s-out-2")
        self.ask(data)
        out = self.post(data, self.bash_response())
        text = self.shown(out)
        self.assertEqual(leaks(text), [])
        self.assertIn("Output hidden", text)
        self.assertIn("NOT shown", text)

    def test_consented_read_of_sensitive_file_is_pseudonymized_not_blocked(self):
        if not presidio_running():
            self.skipTest("Presidio is not running")
        path = str(self.root / "sens" / "people.csv")
        data = self.data(session="s-out-3", tool="Read", tool_input={"file_path": path})
        self.ask(data)
        response = {"type": "text", "file": {"filePath": path, "content": self.record, "numLines": 1, "startLine": 1, "totalLines": 1}}
        out = self.post(data, response)
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(leaks(updated["file"]["content"]), [])
        self.assertNotIn("Output hidden", updated["file"]["content"])
        self.assertEqual(updated["file"]["filePath"], path)

    def test_consented_grep_and_mcp_text_blocks(self):
        if not presidio_running():
            self.skipTest("Presidio is not running")
        data = self.data(session="s-out-4", tool="Grep", tool_input={"pattern": "x", "path": str(self.root / "sens")})
        store = consent.Store("s-out-4")
        store.grant(self.key("s-out-4", "Grep", data["tool_input"]))
        out = self.post(data, {"mode": "content", "content": self.record, "numLines": 1})
        updated = out["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(leaks(updated["content"]), [])
        self.assertEqual(updated["numLines"], 1)

    def test_consented_mcp_blocks(self):
        # the shape helper alone: text blocks filtered, a non-text block replaced by a placeholder
        if not presidio_running():
            self.skipTest("Presidio is not running")
        cfg = config.load(str(self.root / "work"))
        blocks = [{"type": "text", "text": self.record}, {"type": "image", "data": "AAAA"}]
        out = hook_module._consented_output("mcp__x__y", blocks, cfg)
        text = json.dumps(out, ensure_ascii=False)
        self.assertEqual(leaks(text), [])
        self.assertIn("skipped block image", text)
        self.assertNotIn("AAAA", text)

    def test_consent_needs_a_filtered_tool(self):
        # PostToolUse reaches output_filter only for these tools; the gate and the filter share one set
        cfg = config.load(str(self.root / "work"))
        for tool in ("Bash", "Read", "Grep"):
            self.assertTrue(hook_module.consent_tool(cfg, tool), tool)
        for tool in ("Edit", "Write", "NotebookEdit", "Glob", "mcp__other__tool"):
            self.assertFalse(hook_module.consent_tool(cfg, tool), tool)

    def test_consented_read_of_unknown_shapes_is_hidden(self):
        path = str(self.root / "sens" / "people.csv")
        data = self.data(session="s-out-11", tool="Read", tool_input={"file_path": path})
        consent.Store("s-out-11").grant(self.key("s-out-11", "Read", data["tool_input"]))
        for response in (
            {"type": "notebook", "file": {"filePath": path, "cells": [{"source": self.record}]}},
            {"type": "image", "file": {"base64": "QUJD" * 20, "type": "image/png"}},
            {"type": "pdf", "file": {"filePath": path, "base64": "QUJD" * 20}},
            {"type": "weird"},
        ):
            with self.subTest(type=response.get("type")):
                text = self.shown(self.post(data, response))
                self.assertIn("Output hidden", text)
                self.assertNotIn("QUJD", text)
                self.assertEqual(leaks(text), [])

    def test_consented_grep_filenames_are_filtered(self):
        p = self.PATIENT
        name = f"{p['first_name']}-{p['surname']}.csv"
        data = self.data(session="s-out-12", tool="Grep", tool_input={"pattern": "x", "path": str(self.root / "sens")})
        consent.Store("s-out-12").grant(self.key("s-out-12", "Grep", data["tool_input"]))
        response = {"mode": "files_with_matches", "filenames": [f"/d/{name}"], "numFiles": 1}
        self.write_user(ENGINE_DOWN)
        text = self.shown(self.post(data, response))
        self.assertIn("Output hidden", text)
        self.assertEqual(leaks(text), [])
        if not presidio_running():
            return
        self.write_user(ENGINE_UP)
        updated = self.post(data, response)["hookSpecificOutput"]["updatedToolOutput"]
        self.assertEqual(leaks(json.dumps(updated, ensure_ascii=False)), [])
        self.assertEqual(updated["numFiles"], 1)

    def test_consented_output_hides_encoded_data(self):
        import base64

        if not presidio_running():
            self.skipTest("Presidio is not running")
        blob = base64.b64encode(self.record.encode()).decode()
        data = self.data(self.read_cmd, session="s-out-13")
        consent.Store("s-out-13").grant(self.key("s-out-13", "Bash", data["tool_input"]))
        text = self.shown(self.post(data, self.bash_response(f"data: {blob}")))
        self.assertNotIn(blob, text)
        self.assertEqual(leaks(text), [])
        self.assertIn("encoded content hidden", text)

    def test_hidden_message_does_not_quote_other_exceptions(self):
        data = self.data(self.read_cmd, session="s-out-14")
        consent.Store("s-out-14").grant(self.key("s-out-14", "Bash", data["tool_input"]))
        with unittest.mock.patch("piigate.text.filter_text", side_effect=ValueError(self.record)):
            text = self.shown(self.post(data, self.bash_response()))
        self.assertIn("Output hidden", text)
        self.assertEqual(leaks(text), [])

    def test_not_consented_output_unchanged(self):
        data = self.data("echo hello", session="s-out-5")
        self.assertIsNone(self.post(data, self.bash_response("hello")))

    def test_pending_then_different_input_is_not_consented(self):
        data = self.data(self.read_cmd, session="s-out-6")
        self.ask(data)
        other = self.data(self.read_cmd + " ", session="s-out-6")
        baseline = self.post(self.data(self.read_cmd + " ", session="s-out-6b"), self.bash_response())
        out = self.post(other, self.bash_response())
        self.assertEqual(out, baseline)
        self.assertFalse(consent.Store("s-out-6").is_granted(self.key("s-out-6", "Bash", other["tool_input"])))
        # the pending entry of the asked command is still there (only its own PostToolUse promotes it)
        key = self.key("s-out-6", "Bash", data["tool_input"])
        self.assertTrue(consent.Store("s-out-6").promote_pending(key, data["tool_use_id"]))

    def test_pending_id_with_another_key_hides_the_output(self):
        data = self.data(self.read_cmd, session="s-mism")
        self.ask(data)
        for changed in (
            {**data, "tool_input": {"command": consent.wrap(self.read_cmd + " ")}},
            {**data, "cwd": str(self.root / "sens")},
        ):
            with self.subTest(changed=changed["cwd"]):
                out = self.post(changed, self.bash_response())
                self.assertIn("the call differs", self.shown(out))
                self.assertNotIn(self.record, self.shown(out))
        key = self.key("s-mism", "Bash", data["tool_input"])
        self.assertFalse(consent.Store("s-mism").is_granted(key))
        self.assertTrue(consent.Store("s-mism").promote_pending(key, data["tool_use_id"]))  # still pending, untouched

    def test_refused_ask_is_not_laundered_by_an_allowed_call(self):
        # F1: `cat people.csv` asked in sens/ and refused; the same text in work/ (a harmless file) is allowed. Its
        # PostToolUse must not promote the refused call's pending entry: back in sens/ the gate asks again.
        (self.root / "work" / "people.csv").write_text("a,b\n1,2\n", encoding="utf-8")
        sens, work = self.root / "sens", self.root / "work"
        self.ask(self.data("cat people.csv", cwd=sens, session="s-launder"))
        allowed = self.data("cat people.csv", cwd=work, session="s-launder")
        self.assertIsNone(hook_module.gate(allowed))
        self.post(allowed, self.bash_response("a,b\n1,2"))
        self.ask(self.data("cat people.csv", cwd=sens, session="s-launder"))
        self.assertFalse(consent.Store("s-launder").is_granted(self.key("s-launder", "Bash", {"command": consent.wrap("cat people.csv")}, sens)))

    def test_post_with_another_tool_use_id_does_not_promote(self):
        data = self.data(self.read_cmd, session="s-out-id")
        self.ask(data)
        baseline = self.post(self.data(self.read_cmd, session=None), self.bash_response())
        self.assertEqual(self.post({**data, "tool_use_id": "toolu_other"}, self.bash_response()), baseline)
        missing = {k: v for k, v in data.items() if k != "tool_use_id"}
        self.assertEqual(self.post(missing, self.bash_response()), baseline)
        key = self.key("s-out-id", "Bash", data["tool_input"])
        self.assertFalse(consent.Store("s-out-id").is_granted(key))
        self.assertTrue(consent.Store("s-out-id").promote_pending(key, data["tool_use_id"]))  # still pending for its own id

    def test_grant_in_another_session_is_not_consented(self):
        data = self.data(self.read_cmd, session="s-out-7")
        consent.Store("s-out-7-other").grant(self.key("s-out-7-other", "Bash", data["tool_input"]))
        consent.Store("s-out-7-other").grant(self.key("s-out-7", "Bash", data["tool_input"]) + "x")
        baseline = self.post(self.data(self.read_cmd, session=None), self.bash_response())
        self.assertEqual(self.post(data, self.bash_response()), baseline)

    def test_consent_check_failure_falls_back_to_today(self):
        data = self.data(self.read_cmd, session="s-out-8")
        baseline = self.post(self.data(self.read_cmd, session=None), self.bash_response())
        with unittest.mock.patch.object(consent.Store, "promote_pending", side_effect=OSError("boom")):
            self.assertEqual(self.post(data, self.bash_response()), baseline)

    def test_invalid_project_file_keeps_priority(self):
        (self.root / "work" / ".claude" / "piigate.json").write_text("{not json", encoding="utf-8")
        data = self.data(self.read_cmd, session="s-out-9")
        consent.Store("s-out-9").grant(self.key("s-out-9", "Bash", data["tool_input"]))
        text = self.shown(self.post(data, self.bash_response()))
        self.assertIn("Output hidden", text)
        self.assertEqual(leaks(text), [])

    def test_consent_filtered_is_logged_without_content(self):
        self.write_user(ENGINE_DOWN)
        data = self.data(self.read_cmd, session="s-out-10")
        consent.Store("s-out-10").grant(self.key("s-out-10", "Bash", data["tool_input"]))
        log = config.data_dir() / "decisions.log"
        before = log.read_text(encoding="utf-8") if log.exists() else ""
        self.post(data, self.bash_response())
        added = log.read_text(encoding="utf-8")[len(before):]
        self.assertIn("consent-filtered", added)
        self.assertEqual(leaks(added), [])


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
