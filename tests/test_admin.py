"""piigate-admin tests — the root helper (synthetic data only; SYSTEM_DIR is a temporary directory, no real root)."""

import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(ROOT / "lib"))

import admin_main  # noqa: E402
from piigate import admin, config, project  # noqa: E402

REAL_CALLER_UID = admin.caller_uid
TMP = Path(tempfile.mkdtemp(prefix="piigate-admin-test-"))
UID = os.getuid()


ENV: dict = {}


def run(*argv: str, env: dict | None = None) -> tuple[int, str, str]:
    """Runs the CLI; by default as sudo does it (SUDO_UID), project-add as pkexec does (PKEXEC_UID)."""
    global ENV
    key = "PKEXEC_UID" if argv[:1] == ("project-add",) else "SUDO_UID"
    ENV = {key: str(UID)} if env is None else env
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = admin.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class AdminCase(unittest.TestCase):
    def setUp(self):
        self.system = Path(tempfile.mkdtemp(dir=TMP, prefix="etc-")) / "piigate"  # created by the helper itself
        self.patches = [
            unittest.mock.patch.object(config, "SYSTEM_DIR", self.system),
            unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", UID),
            unittest.mock.patch.object(os, "geteuid", lambda: 0),
            unittest.mock.patch.object(admin, "env_get", lambda name: ENV.get(name)),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.install()

    def install(self):
        """The installer's part: an empty system configuration (its existence is what `set`/`restore` require)."""
        self.system.mkdir(mode=0o755)
        os.chmod(self.system, 0o755)
        (self.system / "config.json").write_text("{}\n", encoding="utf-8")
        os.chmod(self.system / "config.json", 0o644)

    def conf(self) -> dict:
        return json.loads((self.system / "config.json").read_text(encoding="utf-8"))

    def journal(self, name: str = "dziennik") -> list[dict]:
        text = (self.system / "historia" / f"{name}.jsonl").read_text(encoding="utf-8")
        return [json.loads(line) for line in text.splitlines()]

    def no_tmp(self):
        left = [str(p) for p in self.system.rglob("*") if p.name.endswith(".tmp")]
        self.assertEqual(left, [])


class TestOps(unittest.TestCase):
    def test_parse_roundtrip(self):  # RF1
        args = ["sources.directories+=~/Dokumenty/Klient X=1", "consent=false", "sources.extensions-=.csv", "text.labels={}"]
        ops = admin.parse_ops(args)
        self.assertEqual(ops[0], admin.Op("sources.directories", "+=", "~/Dokumenty/Klient X=1"))
        self.assertEqual(admin.format_ops(ops), args)
        polish = ["sources.directories+=/home/ż/Zażółć gęślą=jaźń"]
        self.assertEqual(admin.format_ops(admin.parse_ops(polish)), polish)

    def test_parse_rejects(self):
        for bad in ("noequals", "=x", "bad key=1", "a=b\nc", "a=b\x1b[31m", "a=b‮c"):
            with self.assertRaises(admin.AdminError, msg=bad):
                admin.parse_ops([bad])

    def test_printable_classes(self):  # E: one example per rejected class
        rejected = {
            "Cc tab": "a\tb", "Cf zero width": "a\u200bb", "Cf RLO": "a\u202eb", "Co private": "a\ue000b",
            "Cs surrogate": "a\udc80b", "Cn unassigned": "a\u0378b", "Zl": "a\u2028b", "Zp": "a\u2029b",
            "Mn combining": "e\u0301", "Me enclosing": "a\u20ddb", "Zs nbsp": "a\u00a0b", "Zs ideographic": "a\u3000b",
            "hangul filler 115F": "a\u115fb", "hangul filler 1160": "a\u1160b", "3164": "a\u3164b", "FFA0": "a\uffa0b",
            "braille blank": "a\u2800b", "not NFC": "\u1100\u1161", "leading space": " ab",
            "trailing space": "ab ", "latin+cyrillic": "p\u0430ypal", "latin+greek": "a\u03b1",
        }
        for name, value in rejected.items():
            with self.assertRaises(admin.AdminError, msg=name):
                admin._printable(value, "x")
        import unicodedata

        self.assertNotEqual(unicodedata.normalize("NFC", "\u1100\u1161"), "\u1100\u1161")
        for ok in ("~/Dokumenty/Klient Łódź", "ąęłóśżźćń ĄĘŁÓŚŻŹĆŃ", "Привет мир", "αβγ", "a b", ""):
            admin._printable(ok, "x")

    def test_json_values_checked_recursively(self):
        for bad in ('{"a": ["x\\u202ey"]}', '{"k\\u200b": "v"}'):
            with self.assertRaises(admin.AdminError, msg=bad):
                admin.apply_ops({}, admin.parse_ops([f"text.labels={bad}"]))
        self.assertEqual(admin.apply_ops({}, admin.parse_ops(['text.labels={"a":"b"}']))["text"]["labels"], {"a": "b"})
        with self.assertRaises(admin.AdminError):
            admin.apply_ops({}, admin.parse_ops(["text.labels=" + "[" * 5000]))

    def test_ascii_digits_only(self):
        for bad in ("\u0663\u0662", "\uff11"):  # Arabic-Indic, fullwidth digits
            self.assertIsNone(admin.INT_RE.fullmatch(bad))
            self.assertIsNone(admin.FLOAT_RE.fullmatch(bad))
            self.assertIsNone(admin.ID_RE.fullmatch(bad * 4 + "-" + bad * 3))
            self.assertIsNone(admin.UID_RE.fullmatch(bad))

    def test_op_count_limit(self):  # H
        ok = [f"sources.extensions+=.e{i}" for i in range(admin.MAX_OPS)]
        self.assertEqual(len(admin.parse_ops(ok)), admin.MAX_OPS)
        with self.assertRaises(admin.AdminError):
            admin.parse_ops([*ok, "consent=false"])

    def test_apply_ops(self):
        cfg = admin.apply_ops({}, admin.parse_ops(["consent=false", "engine.threshold=0.3", "sources.public_repo_min_age_h=5"]))
        self.assertEqual(cfg, {"consent": False, "engine": {"threshold": 0.3}, "sources": {"public_repo_min_age_h": 5}})
        for bad in ("consent=yes", "engine.threshold=abc", "sources.directories=/a", "consent+=x", "nope=1"):
            with self.assertRaises(admin.AdminError, msg=bad):
                admin.apply_ops({}, admin.parse_ops([bad]))

    def test_list_ops_start_from_default(self):
        defaults = {"sources": {"extensions": [".csv", ".pdf"]}}
        cfg = admin.apply_ops({}, admin.parse_ops(["sources.extensions+=.xls"]), defaults)
        self.assertEqual(cfg["sources"]["extensions"], [".csv", ".pdf", ".xls"])
        cfg = admin.apply_ops({}, admin.parse_ops(["sources.extensions-=.csv"]), defaults)
        self.assertEqual(cfg["sources"]["extensions"], [".pdf"])
        for bad in ("sources.extensions+=.csv", "sources.extensions-=.nope"):
            with self.assertRaises(admin.AdminError, msg=bad):
                admin.apply_ops({}, admin.parse_ops([bad]), defaults)


class TestSet(AdminCase):
    def test_set_writes_atomically_and_logs(self):
        code, out, _ = run("set", "consent=false", "--opis", "first")
        self.assertEqual(code, 0, out)
        self.assertEqual(self.conf(), {"consent": False})
        code, _, _ = run("set", "sources.directories+=/data/Klient X=1", "--opis", "second")
        self.assertEqual(code, 0)
        self.assertEqual(self.conf()["sources"]["directories"][-1], "/data/Klient X=1")
        journal = self.journal()
        self.assertEqual([j["description"] for j in journal], ["first", "second"])
        self.assertEqual(journal[1]["ops"], ["sources.directories+=/data/Klient X=1"])
        self.assertEqual(journal[1]["uid"], UID)
        old = json.loads((self.system / "historia" / f"{journal[1]['id']}.json").read_text(encoding="utf-8"))
        self.assertEqual(old, {"consent": False})  # the copy of what was there BEFORE the second change
        self.no_tmp()

    def test_modes(self):
        run("set", "consent=false")
        mode = lambda p: stat.S_IMODE(os.stat(p).st_mode)  # noqa: E731
        self.assertEqual(mode(self.system), 0o755)
        self.assertEqual(mode(self.system / "config.json"), 0o644)
        self.assertEqual(mode(self.system / "historia"), 0o755)
        self.assertEqual(mode(self.system / "historia" / "dziennik.jsonl"), 0o644)
        entry = next((self.system / "historia").glob("2*.json"))
        self.assertEqual(mode(entry), 0o644)  # old versions of a world-readable file: the settings window reads them

    def test_old_private_history_is_repaired(self):
        run("set", "consent=false")
        hist = self.system / "historia"
        os.chmod(hist, 0o700)
        os.chmod(hist / "dziennik.jsonl", 0o600)
        os.chmod(next(hist.glob("2*.json")), 0o600)  # a copy from an older install
        run("set", "consent=true")
        mode = lambda p: stat.S_IMODE(os.stat(p).st_mode)  # noqa: E731
        self.assertEqual(mode(hist), 0o755)
        self.assertEqual(mode(hist / "dziennik.jsonl"), 0o644)
        self.assertEqual(mode(next(hist.glob("2*.json"))), 0o644)

    def test_unrepairable_copy_does_not_block_set(self):
        run("set", "consent=false")
        (self.system / "historia" / "20200101-000000.json").mkdir()  # not a regular file: skipped
        os.symlink("/nonexistent", self.system / "historia" / "20200101-000001.json")
        code, _, err = run("set", "consent=true")
        self.assertEqual((code, err), (0, ""))

    def test_journal_entries_carry_the_config_digest(self):
        import hashlib

        run("set", "consent=false")
        first = self.journal()[-1]
        self.assertEqual(first["sha256"], hashlib.sha256((self.system / "config.json").read_bytes()).hexdigest())
        run("restore", self.journal()[-1]["id"], "consent=true")
        last = self.journal()[-1]
        self.assertEqual(last["sha256"], hashlib.sha256((self.system / "config.json").read_bytes()).hexdigest())

    def test_set_rejects_invalid(self):
        run("set", "consent=false")
        before = (self.system / "config.json").read_bytes()
        for bad in ("engine.threshold=2", "engine.url=x", "ollama.url=http://example.com", "sources.directories+=relative",
                    "sources.directories+=/a/../b", "sources.directories+=~root/x", "sources.directories+={documents}x",
                    "paths.documents=~other", "mail_mcp+=(", "sources.directories=/a"):
            code, _, err = run("set", bad)
            self.assertEqual(code, 1, bad)
            self.assertTrue(err.startswith("piigate-admin:"), err)
        self.assertEqual((self.system / "config.json").read_bytes(), before)
        self.assertEqual(len(self.journal()), 1)

    def test_set_unfiltered_tools_round_trip(self):
        value = [{"name": "t", "commands": ["t"], "mcp_tools": "^mcp__t__", "deny_options": {"--p": ["phi"]}}]
        code, out, err = run("set", "unfiltered_tools=" + json.dumps(value))
        self.assertEqual(code, 0, out + err)
        self.assertEqual(self.conf()["unfiltered_tools"], value)
        for bad in ('unfiltered_tools=["x"]', 'unfiltered_tools=[{"commands":[],"zzz":1}]', "unfiltered_tools+=x", "unfiltered_tools=nope"):
            self.assertEqual(run("set", bad)[0], 1, bad)
        self.assertEqual(self.conf()["unfiltered_tools"], value)

    def test_good_paths_pass(self):
        for ok in ("sources.directories+=~/Dokumenty/Klient", "sources.directories+={documents}/x", "paths.documents=~"):
            self.assertEqual(run("set", ok)[0], 0, ok)

    def test_noop_and_missing_items_refused(self):
        self.assertEqual(run("set", "consent=false")[0], 0)
        self.assertEqual(run("set", "consent=false")[0], 1)  # no-op must not look like a change
        self.assertEqual(run("set", "sources.extensions-=.nonexistent")[0], 1)
        self.assertEqual(len(self.journal()), 1)

    def test_unknown_key_rejected(self):
        code, _, err = run("set", "no.such.key=1")
        self.assertEqual(code, 1)
        self.assertIn("unknown", err)
        self.assertEqual(self.conf(), {})

    def test_not_root_refused(self):
        with unittest.mock.patch.object(os, "geteuid", lambda: 1000):
            for cmd in (["set", "consent=false"], ["restore", "20260101-000000"], ["project-add", str(TMP)]):
                self.assertEqual(run(*cmd)[0], 1, cmd)
        self.assertEqual(self.conf(), {})
        self.assertFalse((self.system / "historia").exists())

    def test_caller_uid_parsing(self):
        for bad in ("", "-1", "abc", "1e3", "12345678901", "\u0661\u0662"):
            with unittest.mock.patch.object(admin, "env_get", lambda name, bad=bad: bad), self.assertRaises(admin.AdminError, msg=bad):
                admin.caller_uid("SUDO_UID")
        with unittest.mock.patch.object(admin, "env_get", lambda name: "1000"):
            self.assertEqual(admin.caller_uid("SUDO_UID"), 1000)
        self.assertEqual(run("set", "consent=false", env={"SUDO_UID": "x"})[0], 1)
        self.assertEqual(run("set", "consent=false", env={})[0], 1)

    def test_pkexec_sudo_guard(self):  # F
        both = {"SUDO_UID": str(UID), "PKEXEC_UID": str(UID)}
        pk = {"PKEXEC_UID": str(UID)}
        proj = Path(tempfile.mkdtemp(dir=TMP, prefix="proj-"))
        (proj / ".claude").mkdir()
        (proj / ".claude" / "piigate.json").write_text("{}", encoding="utf-8")
        run("set", "consent=false")
        cid = self.journal()[0]["id"]
        for cmd in (["set", "engine.threshold=0.4"], ["restore", cid, "consent=true"], ["project-approve", str(proj), "x+=y"],
                    ["history"], ["bogus"]):
            for env in (pk, both):
                code, _, err = run(*cmd, env=env)
                self.assertEqual(code, 1, (cmd, env))
        self.assertEqual(self.conf(), {"consent": False})
        self.assertEqual(run("project-add", str(proj), env={"SUDO_UID": str(UID)})[0], 1)  # sudo may not run project-add
        self.assertEqual(run("project-add", str(proj), env=both)[0], 1)
        self.assertEqual(run("project-add", str(proj), env={})[0], 1)
        self.assertEqual(run("project-add", str(proj), env=pk)[0], 0)

    def test_history_needs_sudo_when_root(self):
        run("set", "consent=false")
        self.assertEqual(run("history", env={"PKEXEC_UID": str(UID)})[0], 1)
        self.assertEqual(run("history", env={})[0], 1)  # root without sudo's uid
        code, out, _ = run("history")
        self.assertEqual(code, 0)
        self.assertIn("consent=false", out)

    def test_argv_too_long(self):  # H
        code, _, err = run("set", "consent=false", "--opis", "x" * 299, *[f"sources.extensions+=.{'y' * 400}{i}" for i in range(23)])
        self.assertEqual(code, 1)
        self.assertIn("8 KiB", err)
        code, _, err = run("set", *[f"sources.extensions+=.e{i}" for i in range(25)])
        self.assertEqual(code, 1)
        self.assertIn("at most", err)
        self.assertEqual(self.conf(), {})

    def test_journal_records_full_list_result(self):  # B
        run("set", "sources.extensions+=.zzz")
        entry = self.journal()[0]
        self.assertEqual(entry["ops"], ["sources.extensions+=.zzz"])
        self.assertEqual(entry["result"], {"sources.extensions": self.conf()["sources"]["extensions"]})
        self.assertGreater(len(entry["result"]["sources.extensions"]), 1)  # defaults came along

    def test_restore(self):  # C
        run("set", "consent=false")
        run("set", "engine.threshold=0.4")
        journal = self.journal()
        self.assertEqual(run("restore", journal[1]["id"])[0], 1)  # the diff is mandatory
        self.assertEqual(run("restore", journal[1]["id"], "engine.threshold=0.4")[0], 1)  # wrong direction
        self.assertEqual(run("restore", journal[1]["id"], "engine.threshold=0.5", "consent=true")[0], 1)  # extra
        self.assertEqual(self.conf(), {"consent": False, "engine": {"threshold": 0.4}})
        self.assertEqual(len(self.journal()), 2)
        default = json.loads(config.DEFAULT_CONFIG.read_text(encoding="utf-8"))["engine"]["threshold"]
        code, out, err = run("restore", journal[1]["id"], f"engine.threshold={default}", "--opis", "undo threshold")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.conf(), {"consent": False})
        journal = self.journal()
        self.assertEqual(len(journal), 3)
        self.assertEqual(journal[2]["description"], "undo threshold")
        self.assertEqual(journal[2]["ops"], [f"engine.threshold={default}"])
        self.assertEqual(journal[2]["restored"], journal[1]["id"])
        self.assertEqual(run("restore", "../../etc/passwd", "a=b")[0], 1)
        self.assertEqual(run("restore", "20200101-000000", "a=b")[0], 1)
        self.assertEqual(run("restore", journal[2]["id"], "consent=false")[0], 1)  # equal to current -> nothing to restore

    def test_restore_list_diff(self):
        run("set", "sources.extensions+=.aaa")
        run("set", "sources.extensions+=.bbb")
        first = self.journal()[1]["id"]  # state before the second change: only .aaa added
        self.assertEqual(run("restore", first, "sources.extensions+=.bbb")[0], 1)
        self.assertEqual(run("restore", first)[0], 1)
        self.assertEqual(run("restore", first, "sources.extensions-=.bbb", "sources.extensions-=.ccc")[0], 1)
        self.assertEqual(run("restore", first, "sources.extensions-=.bbb")[0], 0)
        self.assertNotIn(".bbb", self.conf()["sources"]["extensions"])

    def test_restore_refuses_project_entries_and_ids_are_unique(self):  # I
        proj = Path(tempfile.mkdtemp(dir=TMP, prefix="proj-"))
        (proj / ".claude").mkdir()
        (proj / ".claude" / "piigate.json").write_text(json.dumps({"directories": ["/a"]}), encoding="utf-8")
        self.assertEqual(run("project-add", str(proj))[0], 0)
        run("set", "consent=false")
        (proj / ".claude" / "piigate.json").write_text(json.dumps({"directories": ["/a", "/b"]}), encoding="utf-8")
        run("project-add", str(proj))
        run("set", "consent=true")
        ids = [j["id"] for j in self.journal()]
        self.assertEqual(len(ids), 2)  # project entries are in their own journal
        pids = [json.loads(line)["id"] for line in (self.system / "historia" / "projekty.jsonl").read_text().splitlines()]
        self.assertEqual(len(pids), 2)
        self.assertEqual(len(set(ids + pids)), 4)
        self.assertTrue(all(i.startswith("p-") for i in pids))
        for pid in pids:
            code, _, err = run("restore", pid, "consent=true")
            self.assertEqual(code, 1)
            self.assertIn("project entry", err)
        self.assertEqual(sorted(p.name for p in (self.system / "historia").glob("2*.json")), sorted(f"{i}.json" for i in ids))  # no markers

    def test_two_writes_after_each_other(self):  # RF4
        run("set", "sources.extensions+=.aaa")
        run("set", "sources.extensions+=.bbb")
        self.assertEqual(len(self.journal()), 2)
        self.assertEqual(len(list((self.system / "historia").glob("2*.json"))), 2)
        self.assertEqual(self.conf()["sources"]["extensions"][-2:], [".aaa", ".bbb"])

    def test_concurrent_writes_serialise(self):  # RF4
        run("set", "consent=false")
        items = [f".t{n}" for n in range(8)]
        codes = []

        def work(item):
            admin.set_config(admin.parse_ops([f"sources.extensions+={item}"]), "", UID)
            codes.append(0)

        threads = [threading.Thread(target=work, args=(i,)) for i in items]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(codes, [0] * 8)
        self.assertTrue(set(items) <= set(self.conf()["sources"]["extensions"]))  # no lost update
        self.assertEqual(len(self.journal()), 9)
        self.assertEqual(len({j["id"] for j in self.journal()}), 9)
        self.assertEqual(len(list((self.system / "historia").glob("2*.json"))), 9)
        self.no_tmp()

    def test_history_not_root(self):
        run("set", "consent=false")
        with unittest.mock.patch.object(os, "geteuid", lambda: 1000):
            code, out, _ = run("history")
        self.assertEqual(code, 0)
        self.assertIn("consent=false", out)
        with unittest.mock.patch.object(os, "geteuid", lambda: 1000), unittest.mock.patch("builtins.open", side_effect=PermissionError):
            code, _, err = run("history")
        self.assertEqual(code, 1)
        self.assertIn("root only", err)

    def test_set_and_restore_need_an_installed_system(self):
        (self.system / "config.json").unlink()
        for cmd in (["set", "consent=false"], ["restore", "20260101-000000", "consent=false"]):
            code, _, err = run(*cmd)
            self.assertEqual(code, 1, cmd)
            self.assertIn("system mode is not installed — run the piigate installer", err)
        self.assertFalse((self.system / "config.json").exists())
        self.assertFalse((self.system / "historia").exists())

    def test_refuses_foreign_system_dir(self):
        with unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", UID + 1):
            self.assertEqual(run("set", "consent=false")[0], 1)
        self.system.chmod(0o775)
        self.assertEqual(run("set", "consent=false")[0], 1)
        self.system.chmod(0o755)

    def test_wrapper_is_absolute_and_shellcheck_clean_text(self):
        text = (ROOT / "bin" / "piigate-admin").read_text(encoding="utf-8")
        self.assertIn("exec /usr/bin/python3 -I -B", text)
        self.assertIn("umask 022", text)


class TestProjects(AdminCase):
    def setUp(self):
        super().setUp()
        self.proj = Path(tempfile.mkdtemp(dir=TMP, prefix="proj-"))
        (self.proj / ".claude").mkdir()

    def write(self, data):
        (self.proj / ".claude" / "piigate.json").write_text(json.dumps(data), encoding="utf-8")

    def snapshot(self) -> dict:
        key = project._key(os.path.realpath(self.proj))
        return json.loads((self.system / "projekty" / f"{key}.json").read_text(encoding="utf-8"))

    def test_project_add_only_adds(self):
        self.write({"directories": ["/a"]})
        self.assertEqual(run("project-add", str(self.proj))[0], 0)
        self.assertEqual(self.snapshot()["approved"]["directories"], ["/a"])
        self.assertEqual(self.snapshot()["path"], os.path.realpath(self.proj))
        self.write({"directories": ["/a", "/b"]})
        self.assertEqual(run("project-add", str(self.proj))[0], 0)
        self.assertEqual(self.snapshot()["approved"]["directories"], ["/a", "/b"])
        self.write({})
        code, _, err = run("project-add", str(self.proj))
        self.assertEqual(code, 1, err)
        self.assertEqual(self.snapshot()["approved"]["directories"], ["/a", "/b"])
        self.write({"directories": ["/a", "/c"]})  # a change = a removal of /b
        self.assertEqual(run("project-add", str(self.proj))[0], 1)
        self.assertEqual(self.snapshot()["approved"]["directories"], ["/a", "/b"])
        self.assertEqual(stat.S_IMODE(os.stat(self.system / "projekty").st_mode), 0o755)
        self.no_tmp()

    def test_project_add_refuses_extra_arguments_and_needs_an_installation(self):
        self.assertEqual(run("project-add", str(self.proj), "extra")[0], 1)  # the pkexec path passes exactly <dir>
        self.assertEqual(run("project-add")[0], 1)
        (self.system / "config.json").unlink()  # not installed: like set/restore, nothing is written
        code, _, err = run("project-add", str(self.proj))
        self.assertEqual(code, 1)
        self.assertIn("not installed", err)

    def test_project_add_patterns_and_consent(self):
        self.write({"patterns": [{"pattern": "ID[0-9]{1,8}", "label": "PATIENT_ID"}], "consent": False})
        self.assertEqual(run("project-add", str(self.proj))[0], 0)
        self.write({"patterns": [{"pattern": "ID[0-9]{1,8}", "label": "PATIENT_ID"}]})  # consent back on = loosening
        self.assertEqual(run("project-add", str(self.proj))[0], 1)

    def test_project_add_rejects_invalid_files(self):
        for bad in ({"exempt_directories": ["/x"]}, {"patterns": [{"pattern": "(a+)+$", "label": "X_Y"}]}, []):
            self.write(bad)
            self.assertEqual(run("project-add", str(self.proj))[0], 1, bad)
        (self.proj / ".claude" / "piigate.json").write_text("x" * (admin.MAX_PROJECT_FILE + 1))
        self.assertEqual(run("project-add", str(self.proj))[0], 1)

    def test_project_add_requires_the_caller_to_own_the_project(self):
        """M2: the passwordless pkexec path reads only the caller's own project: the directory, `.claude` and the file
        must belong to PKEXEC_UID (checked with fstat on the opened descriptors)."""
        self.write({"directories": ["/a"]})
        code, _, err = run("project-add", str(self.proj), env={"PKEXEC_UID": str(UID + 1)})
        self.assertEqual(code, 1)
        self.assertIn("not owned by the caller", err)
        self.assertFalse((self.system / "projekty").exists() and any((self.system / "projekty").iterdir()))
        # each component on its own: a foreign directory, `.claude` or file inside an otherwise own project is refused
        real_fstat = os.fstat
        for victim in (self.proj, self.proj / ".claude", self.proj / ".claude" / "piigate.json"):
            ino = os.lstat(victim).st_ino

            def fake_fstat(fd, ino=ino):
                st = real_fstat(fd)
                if st.st_ino != ino:
                    return st
                values = list(st)
                values[stat.ST_UID] = UID + 1
                return os.stat_result(values)

            with unittest.mock.patch.object(admin.os, "fstat", fake_fstat):
                code, _, err = run("project-add", str(self.proj))
            self.assertEqual(code, 1, victim)
            self.assertIn("not owned by the caller", err)
        self.assertEqual(run("project-add", str(self.proj))[0], 0)  # control: the caller's own project is added

    def test_project_add_symlink_refused(self):
        outside = TMP / "outside.json"
        outside.write_text(json.dumps({"directories": ["/evil"]}), encoding="utf-8")
        link = self.proj / ".claude" / "piigate.json"
        link.symlink_to(outside)
        self.assertEqual(run("project-add", str(self.proj))[0], 1)
        self.assertFalse((self.system / "projekty").exists() and any((self.system / "projekty").iterdir()))
        link.unlink()
        real = Path(tempfile.mkdtemp(dir=TMP, prefix="claude-"))
        (real / "piigate.json").write_text("{}", encoding="utf-8")
        (self.proj / ".claude").rmdir()
        (self.proj / ".claude").symlink_to(real)
        self.assertEqual(run("project-add", str(self.proj))[0], 1)

    def test_project_dir_must_be_canonical_and_printable(self):  # D
        self.write({"directories": ["/a"]})
        alias = TMP / "alias-link"
        if alias.is_symlink():
            alias.unlink()
        alias.symlink_to(self.proj)
        code, _, err = run("project-add", str(alias))
        self.assertEqual(code, 1)
        self.assertIn(os.path.realpath(self.proj), err)  # names the canonical path
        self.assertEqual(run("project-add", ".claude/..")[0], 1)
        self.assertEqual(run("project-add", f"{self.proj}/")[0], 1)
        self.assertEqual(run("project-add", f"{self.proj}/../{self.proj.name}")[0], 1)
        spoof = TMP / "pr\u202eoj"  # a real directory whose name would spoof the dialog
        (spoof / ".claude").mkdir(parents=True)
        (spoof / ".claude" / "piigate.json").write_text("{}", encoding="utf-8")
        self.assertEqual(run("project-add", str(spoof))[0], 1)
        self.assertEqual(run("project-approve", str(spoof), "directories-=/a")[0], 1)
        self.assertEqual(run("project-add", str(self.proj))[0], 0)
        self.assertEqual(self.snapshot()["path"], os.path.realpath(self.proj))

    def test_project_add_fifo_refused_quickly(self):  # G
        fifo = self.proj / ".claude" / "piigate.json"
        os.mkfifo(fifo)
        result = []
        t = threading.Thread(target=lambda: result.append(run("project-add", str(self.proj))[0]), daemon=True)
        t.start()
        t.join(10)
        self.assertFalse(t.is_alive(), "root hung on a FIFO")
        self.assertEqual(result, [1])

    def test_project_add_size_and_list_caps(self):  # G
        path = self.proj / ".claude" / "piigate.json"
        path.write_text(json.dumps({"directories": ["/a"], "_description": "x" * project.MAX_FILE_SIZE}), encoding="utf-8")
        code, _, err = run("project-add", str(self.proj))
        self.assertEqual(code, 1)
        self.assertIn("larger than", err)
        self.write({"directories": [f"/d{i}" for i in range(admin.MAX_LIST_ENTRIES)]})
        self.assertEqual(run("project-add", str(self.proj))[0], 0)
        self.write({"directories": [f"/d{i}" for i in range(admin.MAX_LIST_ENTRIES + 1)]})
        code, _, err = run("project-add", str(self.proj))
        self.assertEqual(code, 1)
        self.assertIn("more than", err)
        self.assertEqual(len(self.snapshot()["approved"]["directories"]), admin.MAX_LIST_ENTRIES)

    def test_project_count_cap(self):  # G
        with unittest.mock.patch.object(admin, "MAX_PROJECTS", 2):
            for n in range(3):
                d = Path(tempfile.mkdtemp(dir=TMP, prefix="many-"))
                (d / ".claude").mkdir()
                (d / ".claude" / "piigate.json").write_text(json.dumps({"tables": [f"t{n}"]}), encoding="utf-8")
                code, _, err = run("project-add", str(d))
                self.assertEqual(code, 0 if n < 2 else 1, err)
            self.write({"tables": ["again"]})  # an already known project may still add entries
            self.assertEqual(run("project-add", str(d))[0], 1)  # (d is the refused 3rd one: still new)
            first = next((self.system / "projekty").glob("*.json"))
            snap = json.loads(first.read_text(encoding="utf-8"))
            path = snap["path"]
            (Path(path) / ".claude" / "piigate.json").write_text(json.dumps({"tables": [*snap["approved"]["tables"], "t9"]}), encoding="utf-8")
            self.assertEqual(run("project-add", path)[0], 0)

    def test_project_add_journal_is_bounded(self):  # G
        self.write({"directories": ["/secret-looking-path"], "tables": ["t1", "t2"]})
        run("project-add", str(self.proj))
        entry = self.journal("projekty")[-1]
        self.assertEqual(entry["ops"], [])
        self.assertEqual(entry["added"], {"directories": 1, "tables": 2})
        self.assertEqual(len(entry["sha256"]), 64)
        self.assertNotIn("secret-looking-path", json.dumps(entry))

    def test_project_traffic_does_not_rotate_config_journal(self):  # 3
        run("set", "consent=false")
        before = (self.system / "historia" / "dziennik.jsonl").read_bytes()
        with unittest.mock.patch.object(admin, "MAX_JOURNAL", 200):
            for n in range(8):
                self.write({"tables": [f"t{i}" for i in range(n + 1)]})
                self.assertEqual(run("project-add", str(self.proj))[0], 0)
        hist = self.system / "historia"
        self.assertEqual((hist / "dziennik.jsonl").read_bytes(), before)
        self.assertFalse((hist / "dziennik.1.jsonl").exists())
        self.assertTrue((hist / "projekty.1.jsonl").exists())
        self.assertEqual(stat.S_IMODE(os.stat(hist / "projekty.jsonl").st_mode), 0o644)
        self.assertEqual([p.name for p in hist.glob("p-*")], [])
        out = run("history")[1]
        self.assertTrue(out.index("consent=false") < out.index("project-add"))  # config entries first

    def test_journal_rotation(self):  # G
        with unittest.mock.patch.object(admin, "MAX_JOURNAL", 300):
            for n in range(6):
                self.assertEqual(run("set", f"sources.extensions+=.r{n}")[0], 0)
        hist = self.system / "historia"
        self.assertTrue((hist / "dziennik.1.jsonl").exists())
        self.assertEqual(stat.S_IMODE(os.stat(hist / "dziennik.1.jsonl").st_mode), 0o644)
        total = len((hist / "dziennik.1.jsonl").read_text().splitlines()) + len((hist / "dziennik.jsonl").read_text().splitlines())
        self.assertLessEqual(total, 6)
        self.assertGreaterEqual(total, 2)

    def test_project_approve_mismatch(self):
        self.write({"directories": ["/a", "/b"]})
        run("project-add", str(self.proj))
        self.write({"directories": ["/a"]})
        before = self.snapshot()
        for wrong in (["directories-=/zzz"], ["directories-=/b", "tables-=x"], ["directories+=/b"], []):
            self.assertEqual(run("project-approve", str(self.proj), *wrong)[0], 1, wrong)
        self.assertEqual(self.snapshot(), before)
        code, _, err = run("project-approve", str(self.proj), "directories-=/b")
        self.assertEqual(code, 0, err)
        self.assertEqual(self.snapshot()["approved"]["directories"], ["/a"])

    def test_project_approve_format_mixed(self):
        self.write({"directories": ["/a"], "patterns": [{"pattern": "ID[0-9]{1,8}", "label": "PATIENT_ID"}], "consent": False})
        run("project-add", str(self.proj))
        self.write({"directories": ["/b"], "tables": ["t1"]})
        expected = ["consent-=false", "directories-=/a", "directories+=/b", "patterns-=PATIENT_ID:ID[0-9]{1,8}", "tables+=t1"]
        self.assertEqual(run("project-approve", str(self.proj), *reversed(expected))[0], 0)
        self.assertEqual(self.snapshot()["approved"]["directories"], ["/b"])
        self.assertEqual(self.journal("projekty")[-1]["ops"], sorted(expected))

    def test_project_approve_needs_snapshot_and_change(self):
        self.write({"directories": ["/a"]})
        self.assertEqual(run("project-approve", str(self.proj), "directories+=/a")[0], 1)  # no snapshot
        run("project-add", str(self.proj))
        self.assertEqual(run("project-approve", str(self.proj), "directories+=/a")[0], 1)  # nothing changed

    def test_wrapper_runs(self):  # the real entry point under python -I, as non-root: must refuse cleanly
        res = subprocess.run([str(ROOT / "bin" / "piigate-admin"), "set", "consent=false"], capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 1)
        self.assertIn("must run as root", res.stderr)
        self.assertNotIn("Traceback", res.stderr)


class TestTrustedTree(unittest.TestCase):  # A
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=TMP, prefix="plugin-"))
        for d in ("lib/piigate", "bin"):
            (self.root / d).mkdir(parents=True)
        for f in ("lib/admin_main.py", "lib/piigate/admin.py", "bin/piigate-admin", "config.json"):
            (self.root / f).write_text("x", encoding="utf-8")
        for p in [self.root, *self.root.rglob("*")]:
            p.chmod(0o755 if p.is_dir() else 0o644)
        patch = unittest.mock.patch.object(admin_main, "TRUSTED_UID", UID)
        patch.start()
        self.addCleanup(patch.stop)

    def test_good_tree(self):
        self.assertIsNone(admin_main.verify_tree(str(self.root), ancestors=False))

    def test_foreign_owner_refused(self):
        with unittest.mock.patch.object(admin_main, "TRUSTED_UID", UID + 1):
            self.assertIn("not owned", admin_main.verify_tree(str(self.root), ancestors=False))

    def test_group_writable_refused(self):
        (self.root / "lib").chmod(0o775)
        self.assertIn("writable", admin_main.verify_tree(str(self.root), ancestors=False))
        (self.root / "lib").chmod(0o755)
        (self.root / "lib/piigate/admin.py").chmod(0o646)
        self.assertIn("writable", admin_main.verify_tree(str(self.root), ancestors=False))

    def test_symlink_in_tree_refused(self):
        (self.root / "lib/piigate/evil.py").symlink_to(self.root / "config.json")
        self.assertIn("symlink", admin_main.verify_tree(str(self.root), ancestors=False))
        (self.root / "lib/piigate/evil.py").unlink()
        (self.root / "config.json").unlink()
        (self.root / "config.json").symlink_to(self.root / "bin/piigate-admin")
        self.assertIn("symlink", admin_main.verify_tree(str(self.root), ancestors=False))

    def test_pycache(self):  # 2
        self.assertIsNone(admin_main.verify_tree(str(self.root), ancestors=False))  # no __pycache__ at all
        cache = self.root / "lib/piigate/__pycache__"
        cache.mkdir()
        cache.chmod(0o775)
        (cache / "admin.cpython-314.pyc").write_bytes(b"x")
        self.assertIn("writable", admin_main.verify_tree(str(self.root), ancestors=False))  # correct refusal
        cache.chmod(0o755)
        (cache / "admin.cpython-314.pyc").chmod(0o644)
        self.assertIsNone(admin_main.verify_tree(str(self.root), ancestors=False))

    def test_unlistable_subtree_refused(self):  # 4
        sub = self.root / "lib/piigate/sealed"
        sub.mkdir()
        (sub / "x.py").write_text("x")
        sub.chmod(0o000)
        self.addCleanup(sub.chmod, 0o755)
        if os.access(sub, os.R_OK):
            self.skipTest("running as a user who can list anything")
        self.assertIsNotNone(admin_main.verify_tree(str(self.root), ancestors=False))

    def test_missing_config_refused(self):
        (self.root / "config.json").unlink()
        self.assertIsNotNone(admin_main.verify_tree(str(self.root), ancestors=False))

    def test_ancestors(self):
        self.assertIsNotNone(admin_main.verify_tree(str(self.root)))  # /tmp is world-writable: refused
        with unittest.mock.patch.object(admin_main, "TRUSTED_UID", 0):
            self.assertIsNone(admin_main.check_ancestors("/usr/lib"))
            self.assertIn("writable", admin_main.check_ancestors(str(TMP)))  # /tmp is world-writable

    def test_main_checks_only_as_root(self):
        with unittest.mock.patch.object(os, "geteuid", lambda: 0), unittest.mock.patch.object(admin_main, "verify_tree", lambda root: "boom"):
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(admin_main.main(), 1)
            self.assertIn("not trusted", err.getvalue())
        empty = Path(tempfile.mkdtemp(dir=TMP, prefix="etc-"))
        with unittest.mock.patch.object(os, "geteuid", lambda: 1000), unittest.mock.patch.object(admin_main, "verify_tree", lambda root: "boom"), \
                unittest.mock.patch.object(config, "SYSTEM_DIR", empty), unittest.mock.patch.object(sys, "argv", ["x", "history"]), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(admin_main.main(), 0)  # not root: no tree check, history just works


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
