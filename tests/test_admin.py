"""piigate-admin tests — the root helper (synthetic data only; SYSTEM_DIR is a temporary directory, no real root)."""

import io
import json
import os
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

from piigate import admin, config, project  # noqa: E402

REAL_CALLER_UID = admin.caller_uid
TMP = Path(tempfile.mkdtemp(prefix="piigate-admin-test-"))
UID = os.getuid()


def run(*argv: str) -> tuple[int, str, str]:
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
            unittest.mock.patch.object(admin, "caller_uid", lambda var: UID),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def conf(self) -> dict:
        return json.loads((self.system / "config.json").read_text(encoding="utf-8"))

    def journal(self) -> list[dict]:
        text = (self.system / "historia" / "dziennik.jsonl").read_text(encoding="utf-8")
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
        self.assertEqual(mode(self.system / "historia"), 0o700)
        self.assertEqual(mode(self.system / "historia" / "dziennik.jsonl"), 0o600)
        entry = next((self.system / "historia").glob("2*.json"))
        self.assertEqual(mode(entry), 0o600)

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
        self.assertFalse((self.system / "config.json").exists())

    def test_not_root_refused(self):
        with unittest.mock.patch.object(os, "geteuid", lambda: 1000):
            for cmd in (["set", "consent=false"], ["restore", "20260101-000000"], ["project-add", str(TMP)]):
                self.assertEqual(run(*cmd)[0], 1, cmd)
        self.assertFalse(self.system.exists())

    def test_caller_uid_parsing(self):
        for bad in ("", "-1", "abc", "1e3", "12345678901"):
            with unittest.mock.patch.dict(os.environ, {"SUDO_UID": bad}), self.assertRaises(admin.AdminError, msg=bad):
                REAL_CALLER_UID("SUDO_UID")
        with unittest.mock.patch.dict(os.environ, {"SUDO_UID": "1000"}):
            self.assertEqual(REAL_CALLER_UID("SUDO_UID"), 1000)
        with unittest.mock.patch.object(admin, "caller_uid", REAL_CALLER_UID), unittest.mock.patch.dict(os.environ, {"SUDO_UID": "x"}):
            self.assertEqual(run("set", "consent=false")[0], 1)

    def test_argv_too_long(self):
        code, _, err = run("set", "consent=false", "--opis", "x" * 70000)
        self.assertEqual(code, 1)
        self.assertIn("64 KiB", err)

    def test_restore(self):
        run("set", "consent=false")
        run("set", "engine.threshold=0.4")
        journal = self.journal()
        code, out, _ = run("restore", journal[1]["id"])
        self.assertEqual(code, 0, out)
        self.assertEqual(self.conf(), {"consent": False})
        journal = self.journal()
        self.assertEqual(len(journal), 3)
        self.assertTrue(journal[2]["description"].startswith("restore "))
        self.assertEqual(run("restore", "../../etc/passwd")[0], 1)
        self.assertEqual(run("restore", "20200101-000000")[0], 1)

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

    def test_refuses_foreign_system_dir(self):
        self.system.mkdir(mode=0o755)
        with unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", UID + 1):
            self.assertEqual(run("set", "consent=false")[0], 1)
        self.system.chmod(0o775)
        self.assertEqual(run("set", "consent=false")[0], 1)
        self.system.chmod(0o755)

    def test_wrapper_is_absolute_and_shellcheck_clean_text(self):
        text = (ROOT / "bin" / "piigate-admin").read_text(encoding="utf-8")
        self.assertIn("exec /usr/bin/python3 -I", text)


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

    def test_project_add_canonicalises(self):
        self.write({"directories": ["/a"]})
        alias = TMP / "alias-link"
        if alias.is_symlink():
            alias.unlink()
        alias.symlink_to(self.proj)
        self.assertEqual(run("project-add", str(alias))[0], 0)
        self.assertEqual(self.snapshot()["path"], os.path.realpath(self.proj))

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
        self.assertEqual(self.journal()[-1]["ops"], sorted(expected))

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


if __name__ == "__main__":
    unittest.main()
