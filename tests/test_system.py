"""Installation checks (piigate.system) on a fake root tree in a temporary directory."""

import hashlib
import json
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from piigate import config, system  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix="piigate-system-test-"))
UID = os.getuid()


def put(path: Path, data: bytes | str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data.encode() if isinstance(data, str) else data)
    os.chmod(path, mode)


class SystemChecks(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=TMP))
        p = unittest.mock.patch.object(system, "ROOT_UID", UID)
        p.start()
        self.addCleanup(p.stop)
        q = unittest.mock.patch.object(config, "system_mode", lambda: False)  # the real /etc is not under test
        q.start()
        self.addCleanup(q.stop)
        etc = self.root / "etc/piigate"
        etc.mkdir(parents=True)
        os.chmod(etc, 0o755)
        self.config = json.dumps({"paths": {"documents": "/srv/docs"}}).encode()
        put(etc / "config.json", self.config, 0o644)
        hist = etc / "historia"
        hist.mkdir()
        os.chmod(hist, 0o755)
        self.journal = hist / "dziennik.jsonl"
        self.log({"id": "1", "sha256": hashlib.sha256(self.config).hexdigest()})
        put(self.root / system.MANAGED_FILE, json.dumps(system.managed_settings()), 0o644)
        (self.root / "opt/piigate/1.0.28").mkdir(parents=True)
        os.chmod(self.root / "opt/piigate/1.0.28", 0o755)
        os.symlink("/opt/piigate/1.0.28", self.root / "opt/piigate/current")
        put(self.root / "usr/local/bin/rootwhy", "#!/bin/sh\n", 0o755)

    def log(self, entry: dict, mode: int = 0o644) -> None:
        with open(self.journal, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        os.chmod(self.journal, mode)

    def failed(self) -> list[str]:
        return [c.text["en"] for c in system.checks(self.root) if not c.ok]

    def test_complete_install_is_all_ok(self):
        self.assertEqual(self.failed(), [])

    def test_texts_have_both_languages(self):
        for c in system.checks(self.root):
            self.assertTrue(c.text["pl"] and c.text["en"])

    def test_managed_settings_value(self):
        self.assertEqual(
            system.managed_settings(),
            {
                "extraKnownMarketplaces": {"piigate": {"source": {"source": "directory", "path": "/opt/piigate/current"}}},
                "enabledPlugins": {"piigate@piigate": True},
                "env": {k: "" for k in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "BASH_ENV", "ENV")},
            },
        )

    def test_content_changed_outside_the_window(self):
        put(self.root / "etc/piigate/config.json", b'{"consent": false, "paths": {"documents": "/srv/docs"}}', 0o644)
        self.assertEqual(len(self.failed()), 1)
        self.assertIn("changed outside the window", self.failed()[0])

    def test_no_history_entry_with_digest(self):
        self.journal.write_text('{"id": "x"}\n')
        self.assertIn("no history entry for the current file", self.failed()[0])
        self.journal.write_text("")
        self.assertIn("no history entry for the current file", self.failed()[0])

    def test_torn_lines_are_skipped(self):
        self.log({"id": "2", "sha256": hashlib.sha256(self.config).hexdigest()})
        with open(self.journal, "a") as f:
            f.write('{"id": "3", "sha2')
        self.assertEqual(self.failed(), [])

    def test_last_entry_decides(self):
        self.log({"id": "2", "sha256": "0" * 64})
        self.assertIn("changed outside the window", self.failed()[0])

    def test_journal_missing_or_unsafe(self):
        os.chmod(self.journal, 0o666)
        self.assertIn("cannot verify", self.failed()[0])
        self.journal.unlink()
        self.assertIn("cannot verify", self.failed()[0])

    def test_journal_owner_is_checked(self):
        with unittest.mock.patch.object(system, "ROOT_UID", UID + 1):
            self.assertIn("cannot verify", " ".join(self.failed()))

    def test_config_writable_by_others(self):
        os.chmod(self.root / "etc/piigate/config.json", 0o664)
        self.assertTrue(any("writable by group or others" in t for t in self.failed()))

    def test_directory_writable_by_others(self):
        os.chmod(self.root / "etc/piigate", 0o777)
        self.assertTrue(any(t.startswith("/etc/piigate:") for t in self.failed()))

    def test_config_is_a_symlink(self):
        c = self.root / "etc/piigate/config.json"
        c.rename(self.root / "etc/other.json")
        os.symlink("../other.json", c)
        self.assertTrue(self.failed())

    def test_missing_managed_entry(self):
        (self.root / system.MANAGED_FILE).unlink()
        self.assertEqual(len(self.failed()), 1)

    def test_managed_entry_differs(self):
        data = system.managed_settings()
        del data["env"]["PYTHONPATH"]
        put(self.root / system.MANAGED_FILE, json.dumps(data), 0o644)
        self.assertEqual(len(self.failed()), 1)

    def test_current_link_broken_or_outside(self):
        (self.root / "opt/piigate/current").unlink()
        os.symlink("/opt/piigate/missing", self.root / "opt/piigate/current")
        self.assertEqual(len(self.failed()), 1)
        (self.root / "opt/piigate/current").unlink()
        os.symlink("/tmp", self.root / "opt/piigate/current")
        self.assertEqual(len(self.failed()), 1)

    def test_current_version_writable(self):
        os.chmod(self.root / "opt/piigate/1.0.28", 0o775)
        self.assertEqual(len(self.failed()), 1)

    def test_rootwhy_mode(self):
        os.chmod(self.root / "usr/local/bin/rootwhy", 0o775)
        self.assertEqual(len(self.failed()), 1)
        (self.root / "usr/local/bin/rootwhy").unlink()
        self.assertEqual(len(self.failed()), 1)

    def test_documents_empty_is_a_warning(self):
        data = b"{}"
        put(self.root / "etc/piigate/config.json", data, 0o644)
        self.log({"id": "2", "sha256": hashlib.sha256(data).hexdigest()})
        failed = self.failed()
        self.assertEqual(len(failed), 1)
        self.assertIn("falls back to ~/Documents", failed[0])

    def test_parent_directory_group_writable(self):
        for rel in system.PARENT_DIRS:
            os.chmod(self.root / rel, 0o775)
            self.assertTrue(any(t.startswith("/" + rel) for t in self.failed()), rel)
            os.chmod(self.root / rel, 0o755)
        self.assertEqual(self.failed(), [])

    def test_documents_invalid_value(self):
        for bad in ("relative/dir", 5, ["/x"]):
            data = json.dumps({"paths": {"documents": bad}}).encode()
            put(self.root / "etc/piigate/config.json", data, 0o644)
            self.log({"id": "9", "sha256": hashlib.sha256(data).hexdigest()})
            self.assertTrue(any("invalid paths.documents" in t for t in self.failed()), bad)

    def test_overlay_in_system_mode(self):
        report = {"system": True, "ignored": ["sources.extensions: would weaken the system setting"], "error": None}
        with (
            unittest.mock.patch.object(config, "system_mode", lambda: True),
            unittest.mock.patch.object(config, "load", lambda cwd=None: {}),
            unittest.mock.patch.object(config, "load_report", lambda: report),
        ):
            last = system.checks(self.root)[-1]
            self.assertTrue(last.ok)
            self.assertIn("would weaken", last.text["en"])
            report["error"] = "system configuration is broken (x)"
            self.assertFalse(system.checks(self.root)[-1].ok)

    def test_any_installed(self):
        self.assertTrue(system.any_installed(self.root))
        self.assertFalse(system.any_installed(Path(tempfile.mkdtemp(dir=TMP))))


class StatusOutput(unittest.TestCase):
    def run_status(self, installed: bool, system_mode: bool) -> str:
        import io
        from contextlib import redirect_stdout

        import cli
        from piigate import engines

        out = io.StringIO()
        with (
            unittest.mock.patch.object(system, "any_installed", lambda root=Path("/"): installed),
            unittest.mock.patch.object(system, "checks", lambda root=Path("/"): [system.Check(True, {"pl": "a", "en": "fine"}), system.Check(False, {"pl": "b", "en": "broken"})]),
            unittest.mock.patch.object(config, "system_mode", lambda: system_mode),
            unittest.mock.patch.object(config, "sensitive_dirs", lambda cfg: []),
            unittest.mock.patch.object(engines, "presidio_health", lambda cfg: "x"),
            unittest.mock.patch.object(engines, "ollama_health", lambda cfg: "x"),
            unittest.mock.patch.object(engines, "engine_description", lambda cfg: "x"),
            unittest.mock.patch.object(config, "data_dir", lambda: Path(tempfile.mkdtemp(dir=TMP))),
            redirect_stdout(out),
        ):
            cli.status({"ollama": {"enabled": False}})
        return out.getvalue()

    def test_section_in_system_mode(self):
        out = self.run_status(True, True)
        self.assertIn("system install:", out)
        self.assertIn("  ok fine", out)
        self.assertIn("  !! broken", out)
        self.assertIn("user overlay", out)
        self.assertIn("can only tighten", out)

    def test_no_section_outside_system_mode(self):
        out = self.run_status(False, False)
        self.assertNotIn("system install:", out)
        self.assertNotIn("overlay", out)


if __name__ == "__main__":
    unittest.main()
