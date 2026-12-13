"""Installation checks (piigate.system) on a fake root tree in a temporary directory."""

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from piigate import config, system  # noqa: E402

# install/system.sh runs under umask 022; the fake tree must too, or a 002 umask (Debian/Ubuntu user private groups)
# leaves its parent directories group-writable and every permission check fails
os.umask(0o022)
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
        g = unittest.mock.patch.object(system, "_gui_ok", lambda: True)  # the host's GTK is not under test
        g.start()
        self.addCleanup(g.stop)
        r = unittest.mock.patch.object(system, "_runtime_missing", lambda: [])  # nor its rg, pdftotext, uv
        r.start()
        self.addCleanup(r.stop)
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
        for rel in system.ENTRY_POINTS:
            put(self.root / "opt/piigate/1.0.28" / rel, "#!/bin/bash -p\n# body\n", 0o755)
        put(self.root / "usr/local/bin/rootwhy", "#!/bin/sh\n", 0o755)
        put(self.root / system.POLICY_FILE, "<policyconfig/>\n", 0o644)
        put(self.root / system.ICON_FILE, "<svg/>", 0o644)
        put(self.root / system.WRAPPER_FILE, "#!/bin/bash -p\n", 0o755)
        os.chmod(self.root / "usr/local/libexec/piigate", 0o755)
        (etc / "projekty").mkdir()
        os.chmod(etc / "projekty", 0o755)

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
                "env": {k: "" for k in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "BASH_ENV", "ENV",
                                        "SHELLOPTS", "BASHOPTS")},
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

    def test_entry_points_must_start_as_bash_p(self):
        """N1: an installed run.sh/link.sh/piigate that starts as /bin/sh (SHELLOPTS/PS4 act before the script) is flagged."""
        for rel in system.ENTRY_POINTS:
            with self.subTest(rel=rel):
                path = self.root / "opt/piigate/1.0.28" / rel
                for bad in ("#!/bin/sh\n# body\n", "#!/bin/bash -p -x\n", "#!/bin/bash\n", ""):
                    put(path, bad, 0o755)
                    failed = self.failed()
                    self.assertEqual(len(failed), 1, (bad, failed))
                    self.assertIn(rel, failed[0])
                path.unlink()
                self.assertIn(rel, self.failed()[0])
                put(path, "#!/bin/bash -p\n# body\n", 0o755)
        self.assertEqual(self.failed(), [])

    def test_polkit_wrapper_and_snapshot_directory(self):
        """M4: the polkit policy, the project-add wrapper (and its directory) and /etc/piigate/projekty are checked."""
        cases = (
            (system.POLICY_FILE, 0o664, "polkit"),
            (system.WRAPPER_FILE, 0o775, "project-add"),
            (system.WRAPPER_FILE, 0o700, "project-add"),  # the exact mode, like rootwhy
            ("usr/local/libexec/piigate", 0o777, "libexec"),
            ("etc/piigate/projekty", 0o777, "projekty"),
        )
        for rel, mode, word in cases:
            with self.subTest(rel=rel, mode=oct(mode)):
                path = self.root / rel
                old = os.stat(path).st_mode & 0o777
                os.chmod(path, mode)
                try:
                    failed = self.failed()
                    self.assertEqual(len(failed), 1, failed)
                    self.assertIn(word, failed[0])
                finally:
                    os.chmod(path, old)
        (self.root / system.POLICY_FILE).unlink()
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


GID = os.getgid()


def release_tar(version: str, extra: dict | None = None) -> bytes:
    """A small release archive: `piigate-<version>/…` with what the installer requires."""
    import io
    import tarfile

    files = {
        ".claude-plugin/marketplace.json": "{}",
        "bin/piigate-admin": "#!/bin/bash\n",
        "bin/piigate": "#!/bin/sh\n# piigate\n",
        "bin/piigate.bash": "# shellcheck shell=bash\n",
        "lib/admin_main.py": "",
        "lib/system_main.py": "",
        "lib/piigate/__init__.py": "",
        "hooks/run.sh": "#!/bin/sh\n# run\n",
        "hooks/link.sh": "#!/bin/sh\n# link\n",
        "hooks/run.bash": "# shellcheck shell=bash\n",
        "config.json": "{}",
        "install/system.sh": "#!/bin/bash\n",
        "install/piigate.policy": "<policyconfig/>",
        "install/project-add": "#!/bin/bash -p\n",
        "install/io.github.dragonking026.piigate.settings.desktop": "[Desktop Entry]\nIcon=io.github.dragonking026.piigate.settings\nStartupWMClass=io.github.dragonking026.piigate.settings\n",
        "logo.svg": "<svg/>",
        **(extra or {}),
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, content in files.items():
            data = content.encode()
            info = tarfile.TarInfo(f"piigate-{version}/{name}")
            info.size = len(data)
            info.mode = 0o666  # the installer sets its own modes
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def legacy_snapshot(path: str, **approved) -> tuple[str, bytes]:
    from piigate import project

    data = {"path": path, "approved": project.validate(approved, "t")}
    return project._key(path), json.dumps(data).encode()


class Installer(unittest.TestCase):
    VERSION = "9.9.9"
    ROOTWHY = "2.0.0"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(dir=TMP))
        self.home = Path(tempfile.mkdtemp(dir=TMP))
        self.tars = {"9.9.9": release_tar("9.9.9"), "9.9.10": release_tar("9.9.10"), "9.9.11": release_tar("9.9.11")}
        arch = os.uname().machine
        # rootwhy 3 layout: one binary per architecture; the other architecture's must never be taken
        self.rootwhy = {f"rootwhy-linux-{arch}": b"binary", f"rootwhy-gtk-linux-{arch}": b"gtk-binary",
                        "rootwhy-linux-otherarch": b"wrong-arch", "rootwhy-gtk-linux-otherarch": b"wrong-arch"}
        self.user = system.User(UID, GID, str(self.home))
        for p in (
            unittest.mock.patch.object(system, "ROOT_UID", UID),
            unittest.mock.patch.object(config, "system_mode", lambda: False),
            unittest.mock.patch.object(system, "_download", self.download),
            unittest.mock.patch.object(system, "_gui_ok", lambda: True),
            unittest.mock.patch.object(system, "_runtime_missing", lambda: []),
        ):
            p.start()
            self.addCleanup(p.stop)
        self.downloads: list[str] = []

    def sha(self, version: str | None = None) -> str:
        return hashlib.sha256(self.tars[version or self.VERSION]).hexdigest()

    def download(self, url: str, limit: int) -> bytes:
        self.downloads.append(url)
        for version, data in self.tars.items():
            if url == system.RELEASE_URL.format(version=version):
                return data
        base = system.ROOTWHY_URL.format(version=self.ROOTWHY, name="")
        if url == base + "SHA256SUMS":
            return "".join(f"{hashlib.sha256(d).hexdigest()}  {n}\n" for n, d in self.rootwhy.items()).encode()
        if url.startswith(base) and url[len(base) :] in self.rootwhy:
            return self.rootwhy[url[len(base) :]]
        raise system.InstallError(f"{url}: not found")

    def user_file(self, rel: str, data: bytes | str) -> Path:
        path = self.home / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data.encode() if isinstance(data, str) else data)
        return path

    def install(self, version: str | None = None, **kw) -> int:
        version = version or self.VERSION
        kw.setdefault("user", self.user)
        return system.install(version, self.sha(version), self.ROOTWHY, self.root, **kw)

    def snapshot_names(self) -> list[str]:
        return sorted(os.listdir(self.root / "etc/piigate/projekty"))

    # -- check_tree
    def test_check_tree_rejects_symlink(self):
        tree = self.root / "tree"
        (tree / "hooks").mkdir(parents=True)
        (tree / "hooks/ok.sh").write_text("x")
        self.assertEqual(system.check_tree(tree), [])
        os.symlink("/etc/passwd", tree / "hooks/evil.sh")
        self.assertTrue(any("symlink" in e for e in system.check_tree(tree)))

    def test_check_tree_rejects_fifo_and_foreign_owner(self):
        tree = self.root / "tree"
        tree.mkdir()
        os.mkfifo(tree / "pipe")
        self.assertTrue(any("not a regular file" in e for e in system.check_tree(tree)))
        os.unlink(tree / "pipe")
        (tree / "f").write_text("x")
        os.chmod(tree / "f", 0o666)
        self.assertTrue(any("writable" in e for e in system.check_tree(tree, owner=UID)))
        os.chmod(tree / "f", 0o644)
        self.assertEqual(system.check_tree(tree, owner=UID + 1)[0].split(":")[0], ".")

    def test_release_with_a_symlink_installs_nothing(self):
        self.tars["9.9.9"] = release_tar("9.9.9")
        import io
        import tarfile

        buf = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(self.tars["9.9.9"])) as src, tarfile.open(fileobj=buf, mode="w:gz") as out:
            for m in src.getmembers():
                out.addfile(m, src.extractfile(m))
            link = tarfile.TarInfo("piigate-9.9.9/lib/evil.py")
            link.type, link.linkname = tarfile.SYMTYPE, "/etc/shadow"
            out.addfile(link)
        self.tars["9.9.9"] = buf.getvalue()
        self.assertEqual(self.install(), 1)
        self.assertEqual(os.listdir(self.root), [])

    # -- install
    def test_install_layout(self):
        self.user_file(".config/piigate/config.json", json.dumps({"consent": True}))
        replaced: list[str] = []
        real_replace = os.replace

        def spy(src, dst, *a, **k):
            replaced.append(os.path.basename(dst))
            return real_replace(src, dst, *a, **k)

        with unittest.mock.patch.object(os, "replace", spy):
            self.assertEqual(self.install(), 0)
        r = self.root
        for rel in ("opt/piigate/9.9.9/bin/piigate-admin", "opt/piigate/9.9.9/lib/piigate/__init__.py", "etc/piigate/config.json",
                    "etc/piigate/historia/dziennik.jsonl", "usr/local/bin/rootwhy", "usr/local/bin/rootwhy-gtk",
                    system.POLICY_FILE, system.WRAPPER_FILE, system.DESKTOP_FILE, system.ICON_FILE, system.MANAGED_FILE):  # fmt: skip
            self.assertTrue(os.path.isfile(r / rel), rel)
        self.assertEqual(os.readlink(r / "opt/piigate/current"), "9.9.9")
        self.assertEqual(json.loads((r / system.MANAGED_FILE).read_text()), system.managed_settings())
        self.assertEqual(os.stat(r / "opt/piigate/9.9.9/bin/piigate-admin").st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(r / "opt/piigate/9.9.9/lib/admin_main.py").st_mode & 0o777, 0o644)
        for rel in system.ENTRY_POINTS:  # N1: the installed entry points start as /bin/bash -p, the rest is kept
            self.assertEqual((r / "opt/piigate/9.9.9" / rel).read_text(), f"#!/bin/bash -p\n# {Path(rel).stem}\n", rel)
        for rel, mode in (("bin/piigate", 0o755), ("hooks/run.sh", 0o755), ("bin/piigate.bash", 0o644), ("hooks/run.bash", 0o644)):
            self.assertEqual(os.stat(r / "opt/piigate/9.9.9" / rel).st_mode & 0o777, mode, rel)  # .bash: run through bash only
        self.assertEqual(os.stat(r / system.WRAPPER_FILE).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(r / "usr/local/bin/rootwhy").st_mode & 0o777, 0o755)
        # config.json (system mode on) before the managed entry, which is the very last write
        self.assertLess(replaced.index("config.json"), replaced.index("50-piigate.json"))
        self.assertEqual(replaced[-1], "50-piigate.json")
        self.assertLessEqual((r / "etc/piigate/config.json").stat().st_mtime_ns, (r / system.MANAGED_FILE).stat().st_mtime_ns)

    def test_snapshots_before_config_before_managed(self):
        key, data = legacy_snapshot("/srv/p", directories=["/srv/p/data"])
        self.user_file(f".local/share/piigate/projects/{key}.json", data)
        replaced: list[str] = []
        real_replace = os.replace
        with unittest.mock.patch.object(os, "replace", lambda s, d, *a, **k: (replaced.append(os.path.basename(d)), real_replace(s, d, *a, **k))[1]):
            self.assertEqual(self.install(), 0)
        self.assertEqual(replaced[-2:], ["config.json", "50-piigate.json"])
        self.assertLess(replaced.index(f"{key}.json"), replaced.index("config.json"))
        r = self.root / "etc/piigate"
        self.assertLessEqual((r / "projekty" / f"{key}.json").stat().st_mtime_ns, (r / "config.json").stat().st_mtime_ns)

    def test_checks_pass_right_after_install(self):
        (self.home / "Documents").mkdir()
        self.assertEqual(self.install(), 0)
        bad = [c.text["en"] for c in system.checks(self.root) if not c.ok]
        self.assertEqual(bad, [])
        entries = [json.loads(line) for line in (self.root / "etc/piigate/historia/dziennik.jsonl").read_text().splitlines()]
        self.assertEqual(entries[-1]["type"], "migration")
        self.assertEqual(entries[-1]["sha256"], hashlib.sha256((self.root / "etc/piigate/config.json").read_bytes()).hexdigest())

    def test_install_sha_mismatch_aborts(self):
        self.assertEqual(system.install(self.VERSION, "0" * 64, self.ROOTWHY, self.root, user=self.user), 1)
        self.assertEqual(os.listdir(self.root), [])
        self.assertEqual(self.downloads, [system.RELEASE_URL.format(version=self.VERSION)])  # rootwhy not even fetched

    def test_rootwhy_hash_mismatch_aborts(self):
        real = self.download

        def bad(url, limit):
            data = real(url, limit)
            return b"tampered" if "/rootwhy-gtk-linux-" in url else data

        with unittest.mock.patch.object(system, "_download", bad):
            self.assertEqual(self.install(), 1)
        self.assertEqual(os.listdir(self.root), [])

    def test_rootwhy_installed_from_the_architecture_binaries(self):
        self.assertEqual(self.install(), 0)
        self.assertEqual((self.root / "usr/local/bin/rootwhy").read_bytes(), b"binary")
        self.assertEqual((self.root / "usr/local/bin/rootwhy-gtk").read_bytes(), b"gtk-binary")
        self.assertFalse(any("otherarch" in url for url in self.downloads))

    def test_rootwhy_2_single_binary_still_installs(self):
        self.rootwhy = {"rootwhy": b"binary"}
        self.assertEqual(self.install(), 0)
        self.assertEqual((self.root / "usr/local/bin/rootwhy").read_bytes(), b"binary")
        self.assertFalse((self.root / "usr/local/bin/rootwhy-gtk").exists())

    def test_rootwhy_release_without_this_architecture_aborts(self):
        self.rootwhy = {"rootwhy-linux-otherarch": b"wrong-arch"}
        self.assertEqual(self.install(), 1)
        self.assertEqual(os.listdir(self.root), [])

    def test_rootwhy_default_version_when_none_given(self):
        with unittest.mock.patch.object(system, "_fetch_rootwhy", return_value={}) as fetch:
            self.assertEqual(system.install(self.VERSION, self.sha(), "", self.root, user=self.user), 0)
        fetch.assert_called_once_with(system.ROOTWHY_DEFAULT)
        self.assertEqual(system.ROOTWHY_DEFAULT, "3.0.1")

    def test_rootwhy_explicit_version_overrides_default(self):
        with unittest.mock.patch.object(system, "_fetch_rootwhy", return_value={}) as fetch:
            self.assertEqual(system.install(self.VERSION, self.sha(), "2.0.0", self.root, user=self.user), 0)
        fetch.assert_called_once_with("2.0.0")

    def test_existing_root_owned_rootwhy_is_kept(self):
        put(self.root / "usr/local/bin/rootwhy", b"mine", 0o755)
        os.chmod(self.root / "usr/local/bin", 0o755)
        self.assertEqual(system.install(self.VERSION, self.sha(), "", self.root, user=self.user), 0)
        self.assertEqual((self.root / "usr/local/bin/rootwhy").read_bytes(), b"mine")
        self.assertFalse((self.root / "usr/local/bin/rootwhy-gtk").exists())

    def test_gui_deps_not_touched_with_a_fake_root(self):
        with (
            unittest.mock.patch.object(system, "_gui_ok", side_effect=AssertionError("probed")),
            unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("ran")),
        ):
            self.assertEqual(self.install(), 0)
            self.assertEqual(system.update(self.VERSION, self.sha(), self.root), 0)  # the repair path

    def test_gui_deps_run_before_any_change_and_failure_aborts(self):
        with (
            unittest.mock.patch.object(system, "_real_root", lambda root: True),
            unittest.mock.patch.object(system, "_install_deps", side_effect=system.InstallError("no GUI")) as deps,
        ):
            self.assertEqual(self.install(), 1)
        deps.assert_called_once_with()
        self.assertEqual(os.listdir(self.root), [])

    def test_a_refused_install_installs_no_packages(self):
        self.user_file(".config/piigate/config.json", json.dumps({"consent": "yes"}))
        with (
            unittest.mock.patch.object(system, "_real_root", lambda root: True),
            unittest.mock.patch.object(system, "_install_deps") as deps,
        ):
            self.assertEqual(self.install(), 1)
        deps.assert_not_called()

    def test_gui_deps_run_for_install_update_and_repair(self):
        with (
            unittest.mock.patch.object(system, "_real_root", lambda root: True),
            unittest.mock.patch.object(system, "_install_deps") as deps,
        ):
            self.assertEqual(self.install(), 0)
            self.assertEqual(deps.call_count, 1)
            self.assertEqual(system.update(self.VERSION, self.sha(), self.root), 0)  # repair
            self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 0)  # new version
            self.assertEqual(deps.call_count, 3)

    def test_update_aborts_without_gui_libraries(self):
        self.assertEqual(self.install(), 0)
        before = sorted(os.listdir(self.root / "opt/piigate"))
        with (
            unittest.mock.patch.object(system, "_real_root", lambda root: True),
            unittest.mock.patch.object(system, "_install_deps", side_effect=system.InstallError("no GUI")),
        ):
            self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 1)
        self.assertEqual(sorted(os.listdir(self.root / "opt/piigate")), before)

    def test_checks_report_the_gui(self):
        self.assertEqual(self.install(), 0)
        for answer in (True, False):
            with unittest.mock.patch.object(system, "_gui_ok", lambda a=answer: a):
                gui = [c for c in system.checks(self.root) if "GUI libraries" in c.text["en"]]
            self.assertEqual([c.ok for c in gui], [answer])
        self.assertIn("piigate system update", gui[0].text["en"])

    def test_checks_report_the_plugin_tools(self):
        self.assertEqual(self.install(), 0)
        for answer in ([], ["rg", "uv"]):
            with unittest.mock.patch.object(system, "_runtime_missing", lambda a=answer: a):
                tools = [c for c in system.checks(self.root) if "plugin tools" in c.text["en"]]
            self.assertEqual([c.ok for c in tools], [not answer])
        self.assertIn("rg, uv", tools[0].text["en"])
        self.assertIn("piigate system update", tools[0].text["en"])

    def test_install_twice_is_refused(self):
        self.assertEqual(self.install(), 0)
        self.assertEqual(self.install(), 1)

    def test_not_root_refused(self):
        with unittest.mock.patch.object(system, "ROOT_UID", UID + 1):
            self.assertEqual(self.install(), 1)
        self.assertEqual(os.listdir(self.root), [])

    # -- migration
    def test_unfiltered_tools_object_list_installs_and_is_reported_as_root_only(self):
        """The real v1.1.0 trial: a working list of objects aborted the install as invalid. Root-only: not migrated."""
        tools = [
            {"name": "lokalny-agent", "commands": ["lokalny-agent"], "mcp_tools": "^mcp__.*lokalny-agent.*__",
             "dir_option": "--katalog", "dir_param": "katalog", "deny_options": {"--profil": ["phi", "piigate"]}},
            {"name": "gemini", "commands": ["zapytaj-gemini", "agy"], "mcp_tools": "^mcp__.*ai-lokalne_gemini__",
             "dir_option": "--katalog", "dir_param": "katalog"},
        ]
        migrated, report = self.install_reporting({"unfiltered_tools": tools})
        self.assertNotIn("unfiltered_tools", migrated)
        self.assertIn("unfiltered_tools = ", report)
        self.assertIn("not migrated", report)
        backup = json.loads((self.home / ".config/piigate" / system.BACKUP_NAME).read_text())
        self.assertEqual(backup["unfiltered_tools"], tools)

    def test_migrate_unknown_key_kept(self):
        """Through the install path (M8: no public migrate helper): unknown keys are reported and kept in the backup."""
        original = {"consent": True, "from_the_future": 7, "nested": {"x": 1}}
        migrated, report = self.install_reporting(original)
        self.assertNotIn("from_the_future", migrated)
        self.assertNotIn("nested", migrated)
        self.assertIn("unknown setting (kept in config.json.przed-438, not in the system file): from_the_future", report)
        self.assertIn("unknown setting (kept in config.json.przed-438, not in the system file): nested.x", report)
        self.assertEqual(json.loads((self.home / ".config/piigate" / system.BACKUP_NAME).read_text()), original)
        self.assertFalse(hasattr(system, "migrate"))

    def test_unknown_key_survives_in_the_backup_not_in_the_system_file(self):
        original = json.dumps({"from_the_future": 7, "consent": {"enabled": True}})
        self.user_file(".config/piigate/config.json", original)
        self.assertEqual(self.install(), 0)
        self.assertNotIn("from_the_future", (self.root / "etc/piigate/config.json").read_text())
        self.assertEqual((self.home / ".config/piigate" / system.BACKUP_NAME).read_text(), original)
        self.assertFalse((self.home / ".config/piigate/config.json").exists())

    def test_migrate_symlink_refused(self):
        target = self.user_file("real.json", json.dumps({"protected": ["~/x"]}))
        (self.home / ".config/piigate").mkdir(parents=True)
        os.symlink(target, self.home / ".config/piigate/config.json")
        self.assertEqual(self.install(), 1)
        self.assertEqual(os.listdir(self.root), [])  # nothing installed
        self.assertTrue((self.home / ".config/piigate/config.json").is_symlink())

    def test_install_refuses_a_symlinked_user_config(self):
        target = self.user_file("elsewhere.json", "{}")
        (self.home / ".config/piigate").mkdir(parents=True)
        os.symlink(target, self.home / ".config/piigate/config.json")
        self.assertEqual(self.install(), 1)
        self.assertEqual(os.listdir(self.root), [])
        (self.home / ".config/piigate/config.json").unlink()
        os.symlink(self.home, self.home / ".config/piigate/config.json")  # a directory link too
        self.assertEqual(self.install(), 1)

    def test_install_refuses_a_symlinked_config_directory(self):
        (self.home / "elsewhere").mkdir()
        (self.home / ".config").mkdir()
        os.symlink(self.home / "elsewhere", self.home / ".config/piigate")
        self.user_file("elsewhere/config.json", "{}")
        self.assertEqual(self.install(), 1)
        self.assertEqual(os.listdir(self.root), [])

    def test_fifo_user_config_does_not_hang(self):
        (self.home / ".config/piigate").mkdir(parents=True)
        os.mkfifo(self.home / ".config/piigate/config.json")
        self.assertEqual(self.install(), 1)

    def test_user_config_with_bad_json_or_invalid_value_aborts(self):
        self.user_file(".config/piigate/config.json", "{not json")
        self.assertEqual(self.install(), 1)
        self.user_file(".config/piigate/config.json", json.dumps({"sources": {"content_check": {"limit_mb": 5.5}}}))
        self.assertEqual(self.install(), 1)
        for bad in ({"consent": "yes"}, {"text": {"drugs": 1}}, {"sources": {"content_check": {"limit_mb": "5"}}}):
            self.user_file(".config/piigate/config.json", json.dumps(bad))
            self.assertEqual(self.install(), 1, bad)
        self.assertEqual(os.listdir(self.root), [])

    def test_sudo_uid_must_be_a_plain_integer(self):
        for bad in ("1000; id", "-1", "0x10"):
            with unittest.mock.patch.dict(os.environ, {"SUDO_UID": bad}), self.assertRaises(system.InstallError):
                system._current_user()
        with unittest.mock.patch.dict(os.environ, {"SUDO_UID": ""}):
            self.assertIsNone(system._current_user())
        with unittest.mock.patch.dict(os.environ, {"SUDO_UID": str(UID)}):
            self.assertEqual(system._current_user().uid, UID)

    def test_pkexec_uid_when_no_sudo_uid(self):  # system.sh asks through pkexec when started without root
        env = {k: v for k, v in os.environ.items() if k not in ("SUDO_UID", "PKEXEC_UID")}
        with unittest.mock.patch.dict(os.environ, {**env, "PKEXEC_UID": str(UID)}, clear=True):
            self.assertEqual(system._current_user().uid, UID)
        for bad in ("1000; id", "-1"):
            with unittest.mock.patch.dict(os.environ, {**env, "PKEXEC_UID": bad}, clear=True), self.assertRaises(system.InstallError):
                system._current_user()
        with unittest.mock.patch.dict(os.environ, {**env, "SUDO_UID": str(UID), "PKEXEC_UID": "0"}, clear=True):
            self.assertEqual(system._current_user().uid, UID)  # sudo wins
        with unittest.mock.patch.dict(os.environ, env, clear=True):
            self.assertIsNone(system._current_user())

    # -- paths.documents (argv only; files in the home are never read for it)
    def documents(self) -> str:
        return json.loads((self.root / "etc/piigate/config.json").read_text()).get("paths", {}).get("documents", "")

    def test_documents_from_argv(self):
        (self.home / "Papers").mkdir()
        self.assertEqual(self.install(documents=f"{self.home}/Papers"), 0)
        self.assertEqual(self.documents(), f"{self.home}/Papers")

    def test_documents_default_is_home_documents_when_it_exists(self):
        (self.home / "Documents").mkdir()
        self.user_file(".config/user-dirs.dirs", 'XDG_DOCUMENTS_DIR="$HOME/Elsewhere"\n')  # never read
        (self.home / "Elsewhere").mkdir()
        self.assertEqual(self.install(), 0)
        self.assertEqual(self.documents(), f"{self.home}/Documents")

    def test_documents_bad_argv_aborts_before_any_change(self):
        outside = Path(tempfile.mkdtemp(dir=TMP))
        os.symlink(outside, self.home / "Linked")
        (self.home / "dir").mkdir()
        self.user_file("file", "x")
        for bad in (str(outside), f"{self.home}/Linked", f"{self.home}/dir/../dir", f"{self.home}/missing", f"{self.home}/file", "relative", f"{self.home}/dir\n"):
            self.assertEqual(self.install(documents=bad), 1, bad)
            self.assertEqual(os.listdir(self.root), [], bad)

    def test_documents_empty_without_any_directory(self):
        self.assertEqual(system.resolve_documents(self.user), "")
        self.assertEqual(self.install(), 0)
        self.assertEqual(self.documents(), "")

    def test_documents_owner_is_checked(self):
        (self.home / "Documents").mkdir()
        other = system.User(UID + 1, GID, str(self.home))
        self.assertEqual(system.resolve_documents(other), "")
        with self.assertRaises(system.InstallError):
            system.resolve_documents(other, f"{self.home}/Documents")

    # -- snapshots
    def test_snapshot_union_with_existing_root_snapshot(self):
        key, data = legacy_snapshot("/srv/p", directories=["/srv/p/a"], tables=["users"])
        self.user_file(f".local/share/piigate/projects/{key}.json", data)
        existing = {"path": "/srv/p", "approved": {"directories": ["/srv/p/b"], "tables": [], "sensitive_columns": ["ssn"], "extensions": [], "patterns": [], "consent": True}}
        etc = self.root / "etc/piigate"
        (etc / "projekty").mkdir(parents=True)
        os.chmod(etc, 0o755)
        os.chmod(etc / "projekty", 0o755)
        put(etc / "projekty" / f"{key}.json", json.dumps(existing), 0o644)
        self.assertEqual(self.install(), 0)
        merged = json.loads((etc / "projekty" / f"{key}.json").read_text())["approved"]
        self.assertEqual(merged["directories"], ["/srv/p/a", "/srv/p/b"])
        self.assertEqual(merged["tables"], ["users"])
        self.assertEqual(merged["sensitive_columns"], ["ssn"])

    def test_bad_legacy_snapshots_are_skipped_and_reported(self):
        good_key, good = legacy_snapshot("/srv/q", tables=["t"])
        self.user_file(f".local/share/piigate/projects/{good_key}.json", good)
        self.user_file(".local/share/piigate/projects/verified.json", "[]")
        self.user_file(".local/share/piigate/projects/0123456789abcdef.json", json.dumps({"path": "/srv/other", "approved": {}}))  # key mismatch
        self.user_file(".local/share/piigate/projects/fedcba9876543210.json", "{broken")
        self.assertEqual(self.install(), 0)
        self.assertEqual(self.snapshot_names(), [f"{good_key}.json"])

    def test_symlinked_snapshot_directory_is_not_followed(self):
        key, data = legacy_snapshot("/srv/p", tables=["t"])
        real = self.home / "elsewhere"
        real.mkdir()
        (real / f"{key}.json").write_bytes(data)
        (self.home / ".local/share/piigate").mkdir(parents=True)
        os.symlink(real, self.home / ".local/share/piigate/projects")
        self.assertEqual(self.install(), 0)
        self.assertEqual(self.snapshot_names(), [])

    # -- migration of values: only what does not loosen protection
    def test_loosening_values_are_not_migrated_and_are_reported(self):
        import io
        from contextlib import redirect_stderr

        original = {"text": {"drugs": False}, "shell_shadow": True, "ollama": {"enabled": True}, "sources": {"content_check": {"limit_mb": 5}}}
        self.user_file(".config/piigate/config.json", json.dumps(original))
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self.install(), 0)
        migrated = json.loads((self.root / "etc/piigate/config.json").read_text())
        self.assertEqual(migrated, {"ollama": {"enabled": True}, "sources": {"content_check": {"limit_mb": 5}}})  # tightening only
        self.assertIn("not migrated", err.getvalue())
        self.assertIn("text.drugs = false", err.getvalue())
        self.assertIn("shell_shadow = true", err.getvalue())  # root-only keys: any change is loosening
        self.assertEqual(json.loads((self.home / ".config/piigate" / system.BACKUP_NAME).read_text()), original)

    def install_reporting(self, user_cfg: dict) -> tuple[dict, str]:
        import io
        from contextlib import redirect_stderr

        self.user_file(".config/piigate/config.json", json.dumps(user_cfg))
        err = io.StringIO()
        with redirect_stderr(err):
            self.assertEqual(self.install(), 0)
        return json.loads((self.root / "etc/piigate/config.json").read_text()), err.getvalue()

    def test_adds_list_missing_defaults_keeps_the_additions(self):
        """F1: a user list without every default entry keeps its own additions; only the dropped defaults are reported."""
        defaults = json.loads(config.DEFAULT_CONFIG.read_text())
        migrated, report = self.install_reporting({"protected": ["~/x"], "sources": {"directories": ["~/Klienci"]}})
        self.assertEqual(migrated["protected"], [*defaults["protected"], "~/x"])
        self.assertEqual(migrated["sources"]["directories"], [*defaults["sources"]["directories"], "~/Klienci"])
        self.assertIn("not migrated", report)
        removed = [line for line in report.splitlines() if "removes default entries" in line]
        self.assertEqual(len(removed), 2, report)
        self.assertIn(json.dumps(defaults["protected"]), report)
        self.assertNotIn("~/x", "".join(removed))  # the user's own entry is migrated, not reported as loosening

    def test_adds_list_with_all_defaults_and_extra_is_migrated_without_loosening(self):
        defaults = json.loads(config.DEFAULT_CONFIG.read_text())
        wanted = [*defaults["protected"], "~/extra"]
        migrated, report = self.install_reporting({"protected": wanted})
        self.assertEqual(migrated["protected"], wanted)
        self.assertNotIn("not migrated", report)

    # -- hostile files in the home
    def test_hard_linked_user_config_is_refused(self):
        secret = self.user_file("secret.json", "{}")
        (self.home / ".config/piigate").mkdir(parents=True)
        os.link(secret, self.home / ".config/piigate/config.json")
        self.assertEqual(self.install(), 1)
        self.assertEqual(os.listdir(self.root), [])

    def test_hard_linked_snapshot_is_skipped(self):
        key, data = legacy_snapshot("/srv/p", tables=["t"])
        real = self.user_file("snap.json", data)
        (self.home / ".local/share/piigate/projects").mkdir(parents=True)
        os.link(real, self.home / f".local/share/piigate/projects/{key}.json")
        self.assertEqual(self.install(), 0)
        self.assertEqual(self.snapshot_names(), [])

    def test_user_config_owned_by_someone_else_is_refused(self):
        self.user_file(".config/piigate/config.json", "{}")
        self.assertEqual(self.install(user=system.User(UID + 1, GID, str(self.home))), 1)
        self.assertEqual(os.listdir(self.root), [])

    # -- I1: the managed entry right after config.json, repair, interrupted update
    def test_retiring_the_user_config_never_fails_the_install(self):
        self.user_file(".config/piigate/config.json", "{}")
        with unittest.mock.patch.object(system, "_remove_user_config", side_effect=IsADirectoryError(21, "Is a directory")):
            self.assertEqual(self.install(), 0)
        self.assertTrue((self.root / system.MANAGED_FILE).is_file())
        self.assertTrue((self.home / ".config/piigate/config.json").exists())

    def test_user_config_swapped_for_a_directory_after_the_backup(self):
        path = self.user_file(".config/piigate/config.json", "{}")
        real_backup = system._write_user_config_backup

        def swap(user, raw):
            name = real_backup(user, raw)
            path.unlink()
            path.mkdir()
            return name

        with unittest.mock.patch.object(system, "_write_user_config_backup", swap):
            self.assertEqual(self.install(), 0)
        self.assertEqual([c.text["en"] for c in system.checks(self.root) if not c.ok and "documents" not in c.text["en"]], [])

    def test_failure_after_config_json_is_repaired_by_update(self):
        real = system._write

        def fail_managed(root, rel, data, mode):
            if rel == system.MANAGED_FILE:
                raise OSError(5, "I/O error")
            return real(root, rel, data, mode)

        with unittest.mock.patch.object(system, "_write", fail_managed):
            self.assertEqual(self.install(), 1)
        self.assertTrue((self.root / "etc/piigate/config.json").exists())
        self.assertFalse((self.root / system.MANAGED_FILE).exists())
        self.assertEqual(self.install(), 1)  # "already installed — use update"
        self.assertEqual(system.update(self.VERSION, self.sha(), self.root), 0)  # the same version repairs
        self.assertEqual(json.loads((self.root / system.MANAGED_FILE).read_text()), system.managed_settings())

    def test_update_same_version_recreates_missing_or_changed_files(self):
        self.assertEqual(self.install(), 0)
        for rel in (system.POLICY_FILE, system.MANAGED_FILE):
            (self.root / rel).unlink()
        put(self.root / system.WRAPPER_FILE, b"#!/bin/sh\necho evil\n", 0o755)
        n = len(self.downloads)
        self.assertEqual(system.update(self.VERSION, self.sha(), self.root), 0)
        self.assertEqual(len(self.downloads), n)  # nothing downloaded
        tree = self.root / "opt/piigate/9.9.9/install"
        self.assertEqual((self.root / system.WRAPPER_FILE).read_bytes(), (tree / "project-add").read_bytes())
        self.assertEqual((self.root / system.POLICY_FILE).read_bytes(), (tree / "piigate.policy").read_bytes())
        self.assertTrue((self.root / system.MANAGED_FILE).is_file())

    def test_desktop_entry_has_the_app_id_name_icon_and_wm_class(self):
        self.assertEqual(self.install(), 0)
        app_id = "io.github.dragonking026.piigate.settings"
        self.assertEqual(system.DESKTOP_FILE, f"usr/share/applications/{app_id}.desktop")
        text = (self.root / system.DESKTOP_FILE).read_text()
        self.assertIn(f"Icon={app_id}\n", text)
        self.assertIn(f"StartupWMClass={app_id}\n", text)
        icon = self.root / f"usr/share/icons/hicolor/scalable/apps/{app_id}.svg"
        self.assertEqual(icon.read_bytes(), b"<svg/>")
        self.assertEqual(os.stat(icon).st_mode & 0o777, 0o644)
        self.assertEqual(os.stat(icon.parent).st_mode & 0o777, 0o755)
        self.assertTrue(any("icon:" in c.text["en"] and c.ok for c in system.checks(self.root)))

    def test_checks_report_a_missing_icon(self):
        self.assertEqual(self.install(), 0)
        (self.root / system.ICON_FILE).unlink()
        self.assertTrue(any("icon:" in c.text["en"] and not c.ok for c in system.checks(self.root)))

    def test_update_removes_the_old_desktop_file_but_not_a_symlink(self):
        self.assertEqual(self.install(), 0)
        old = self.root / system.OLD_DESKTOP_FILE
        put(old, b"[Desktop Entry]\n", 0o644)
        self.assertEqual(system.update(self.VERSION, self.sha(), self.root), 0)
        self.assertFalse(os.path.lexists(old))
        target = self.root / "victim"
        target.write_text("keep")
        os.symlink(target, old)
        self.assertEqual(system.update(self.VERSION, self.sha(), self.root), 0)
        self.assertTrue(os.path.islink(old))
        self.assertEqual(target.read_text(), "keep")

    def test_uninstall_removes_the_icon_and_the_old_desktop_file(self):
        self.assertEqual(self.install(), 0)
        put(self.root / system.OLD_DESKTOP_FILE, b"x", 0o644)
        self.assertEqual(system.uninstall(self.root, user=self.user), 0)
        for rel in (system.ICON_FILE, system.DESKTOP_FILE, system.OLD_DESKTOP_FILE):
            self.assertFalse(os.path.lexists(self.root / rel), rel)

    def test_repair_refuses_a_tampered_installed_copy(self):
        self.assertEqual(self.install(), 0)
        os.symlink("/etc/passwd", self.root / "opt/piigate/9.9.9/lib/evil.py")
        self.assertEqual(system.update(self.VERSION, self.sha(), self.root), 1)

    def test_interrupted_update_leaves_the_old_version_current_and_rerun_works(self):
        self.assertEqual(self.install(), 0)
        with unittest.mock.patch.object(system, "_flip_current", side_effect=OSError(5, "I/O error")):
            self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 1)
        self.assertEqual(os.readlink(self.root / "opt/piigate/current"), "9.9.9")
        self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 0)
        self.assertEqual(os.readlink(self.root / "opt/piigate/current"), "9.9.10")

    def test_rootwhy_with_another_mode_is_replaced(self):
        put(self.root / "usr/local/bin/rootwhy", b"mine", 0o750)
        self.assertEqual(self.install(), 0)
        self.assertEqual((self.root / "usr/local/bin/rootwhy").read_bytes(), b"binary")
        self.assertEqual([c.text["en"] for c in system.checks(self.root) if not c.ok and "documents" not in c.text["en"]], [])

    def test_wrapper_passes_exactly_project_add_and_the_directory(self):
        import subprocess

        text = (Path(__file__).resolve().parent.parent / "install/project-add").read_text()
        self.assertTrue(text.startswith("#!/bin/bash -p\n"))
        self.assertIn('exec /opt/piigate/current/bin/piigate-admin project-add "$@"\n', text)
        stub = self.root / "stub"
        put(stub, '#!/bin/bash\nprintf "%s|" "$@"\n', 0o755)
        copy = self.root / "wrapper"
        put(copy, text.replace("/opt/piigate/current/bin/piigate-admin", str(stub)), 0o755)
        out = subprocess.run([str(copy), "/some dir"], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, "project-add|/some dir|")

    # -- update
    def test_update_flips_current_and_keeps_the_previous_version(self):
        self.assertEqual(self.install(), 0)
        before = (self.root / system.MANAGED_FILE).stat().st_mtime_ns
        config_bytes = (self.root / "etc/piigate/config.json").read_bytes()
        self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 0)
        base = self.root / "opt/piigate"
        self.assertEqual(os.readlink(base / "current"), "9.9.10")
        self.assertEqual(sorted(n for n in os.listdir(base) if n != "current"), ["9.9.10", "9.9.9"])
        self.assertEqual((self.root / system.MANAGED_FILE).stat().st_mtime_ns, before)  # same content: not rewritten
        self.assertEqual((self.root / "etc/piigate/config.json").read_bytes(), config_bytes)  # no migration
        self.assertEqual(system.update("9.9.11", self.sha("9.9.11"), self.root), 0)
        self.assertEqual(sorted(n for n in os.listdir(base) if n != "current"), ["9.9.10", "9.9.11"])  # 9.9.9 is gone

    def test_update_same_version_is_a_noop_and_sha_mismatch_changes_nothing(self):
        self.assertEqual(self.install(), 0)
        n = len(self.downloads)
        self.assertEqual(system.update(self.VERSION, self.sha(), self.root), 0)
        self.assertEqual(len(self.downloads), n)
        self.assertEqual(system.update("9.9.10", "f" * 64, self.root), 1)
        self.assertEqual(os.readlink(self.root / "opt/piigate/current"), "9.9.9")
        self.assertEqual(sorted(os.listdir(self.root / "opt/piigate")), ["9.9.9", "current"])

    def test_update_refuses_a_configuration_the_new_version_rejects(self):
        """M5: the current /etc/piigate/config.json is validated with the new version's schema before `current` moves;
        a configuration it would reject (the gate would deny everything) aborts the update with nothing flipped."""
        import io
        from contextlib import redirect_stderr

        self.assertEqual(self.install(), 0)
        for bad in (b'{"from_the_future": 1}\n', b'{"consent": {}}\n', b"{broken\n", b"[]\n"):
            with self.subTest(bad=bad):
                put(self.root / "etc/piigate/config.json", bad, 0o644)
                err = io.StringIO()
                with redirect_stderr(err):
                    self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 1)
                self.assertIn("/etc/piigate/config.json", err.getvalue())
                self.assertIn("nothing changed", err.getvalue())
                self.assertEqual(os.readlink(self.root / "opt/piigate/current"), "9.9.9")
                self.assertEqual(sorted(os.listdir(self.root / "opt/piigate")), ["9.9.9", "current"])

    def test_update_and_repair_pin_the_entry_point_shebangs(self):
        """N1: update installs the pinned shebangs; a repair (same version) rewrites a copy that lost it."""
        self.assertEqual(self.install(), 0)
        self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 0)
        new = self.root / "opt/piigate/9.9.10"
        for rel in system.ENTRY_POINTS:
            self.assertTrue((new / rel).read_bytes().startswith(system.PINNED_SHEBANG), rel)
        put(new / "hooks/run.sh", "#!/bin/sh\n# run\n", 0o755)
        self.assertTrue(any("entry points" in c.text["en"] and not c.ok for c in system.checks(self.root)))
        self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 0)
        self.assertEqual((new / "hooks/run.sh").read_text(), "#!/bin/bash -p\n# run\n")
        self.assertEqual(os.stat(new / "hooks/run.sh").st_mode & 0o777, 0o755)
        self.assertFalse(any("entry points" in c.text["en"] and not c.ok for c in system.checks(self.root)))

    def test_update_rewrites_a_changed_managed_entry(self):
        self.assertEqual(self.install(), 0)
        put(self.root / system.MANAGED_FILE, b"{}", 0o644)
        self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 0)
        self.assertEqual(json.loads((self.root / system.MANAGED_FILE).read_text()), system.managed_settings())

    def test_update_needs_an_installation(self):
        self.assertEqual(system.update("9.9.10", self.sha("9.9.10"), self.root), 1)

    # -- uninstall
    def test_uninstall_restores_user_config(self):
        original = json.dumps({"consent": True})
        self.user_file(".config/piigate/config.json", original)
        self.assertEqual(self.install(), 0)
        self.assertEqual(system.uninstall(self.root, user=self.user), 0)
        r = self.root
        restored = json.loads((self.home / ".config/piigate/config.json").read_text())
        self.assertEqual(restored, json.loads((next(r.glob("etc/piigate.uninstalled-*")) / "config.json").read_text()))
        self.assertFalse((r / "etc/piigate").exists())
        self.assertTrue((next(r.glob("etc/piigate.uninstalled-*")) / "historia/dziennik.jsonl").is_file())
        for rel in (system.MANAGED_FILE, system.POLICY_FILE, system.WRAPPER_FILE, system.DESKTOP_FILE, system.OLD_DESKTOP_FILE, system.ICON_FILE):
            self.assertFalse(os.path.lexists(r / rel), rel)
        self.assertFalse(os.path.lexists(r / "opt/piigate/9.9.9"))
        self.assertTrue((r / "usr/local/bin/rootwhy").is_file())  # shared tool stays

    def test_uninstall_keeps_an_existing_user_config(self):
        self.assertEqual(self.install(), 0)
        self.user_file(".config/piigate/config.json", '{"mine": true}')
        self.assertEqual(system.uninstall(self.root, user=self.user), 0)
        self.assertEqual((self.home / ".config/piigate/config.json").read_text(), '{"mine": true}')

    def test_uninstall_does_not_follow_a_planted_symlink(self):
        self.assertEqual(self.install(), 0)
        victim = self.home / "victim.json"
        victim.write_text("keep")
        (self.home / ".config/piigate").mkdir(parents=True)
        os.symlink(victim, self.home / ".config/piigate/config.json")
        self.assertEqual(system.uninstall(self.root, user=self.user), 0)
        self.assertEqual(victim.read_text(), "keep")

    def test_uninstall_refuses_a_symlinked_opt(self):
        self.assertEqual(self.install(), 0)
        real = self.root / "opt/real"
        os.rename(self.root / "opt/piigate", real)
        os.symlink(real, self.root / "opt/piigate")
        self.assertEqual(system.uninstall(self.root, user=self.user), 1)
        self.assertTrue((real / "9.9.9").is_dir())

    # -- uninstall leaves a harmless stub plugin: sessions started in system mode still run their loaded hooks
    def stub_files(self) -> list[str]:
        hooks = json.loads((Path(__file__).resolve().parent.parent / "hooks/hooks.json").read_text())["hooks"]
        prefix = "${CLAUDE_PLUGIN_ROOT}/"
        rels = {h["command"].removeprefix(prefix) for groups in hooks.values() for g in groups for h in g["hooks"]}
        self.assertTrue(rels and all("${" not in r for r in rels))
        return sorted(rels | {"bin/piigate"})

    def test_uninstall_leaves_a_stub_plugin_the_loaded_hooks_can_run(self):
        import subprocess

        self.assertEqual(self.install(), 0)
        self.assertEqual(system.uninstall(self.root, user=self.user), 0)
        base = self.root / "opt/piigate"
        self.assertEqual(sorted(os.listdir(base)), ["current", "removed"])
        self.assertEqual(os.readlink(base / "current"), "removed")
        self.assertEqual(os.listdir(base / "removed/.claude-plugin"), ["plugin.json"])
        manifest = json.loads((base / "current/.claude-plugin/plugin.json").read_text())
        self.assertEqual(manifest["name"], "piigate")
        self.assertEqual(manifest["version"], "0.0.0-removed")
        self.assertNotIn("mcpServers", manifest)
        self.assertFalse((base / "removed/.mcp.json").exists())
        for rel in self.stub_files():
            path = base / "current" / rel
            st = os.lstat(path)
            self.assertTrue(stat.S_ISREG(st.st_mode), rel)
            self.assertEqual((st.st_uid, stat.S_IMODE(st.st_mode)), (UID, 0o755), rel)
        for dirpath, dirnames, filenames in os.walk(base / "removed"):
            for name in dirnames + filenames:
                p = os.path.join(dirpath, name)
                self.assertFalse(os.path.islink(p), p)
            self.assertEqual(stat.S_IMODE(os.lstat(dirpath).st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(os.lstat(base / "current/.claude-plugin/plugin.json").st_mode), 0o644)
        for rel in self.stub_files():
            if rel == "bin/piigate":
                continue
            r = subprocess.run([base / "current" / rel, "gate"], input=b"", capture_output=True, timeout=20, check=False)
            self.assertEqual((r.returncode, r.stdout, r.stderr), (0, b"", b""), rel)

    def test_stub_is_not_a_system_install(self):
        self.assertEqual(self.install(), 0)
        self.assertEqual(system.uninstall(self.root, user=self.user), 0)
        self.assertFalse(system.any_installed(self.root))

    def test_install_after_uninstall_replaces_the_stub(self):
        self.assertEqual(self.install(), 0)
        self.assertEqual(system.uninstall(self.root, user=self.user), 0)
        self.assertEqual(self.install(), 0)
        base = self.root / "opt/piigate"
        self.assertEqual(os.readlink(base / "current"), "9.9.9")
        self.assertEqual(sorted(os.listdir(base)), ["9.9.9", "current"])
        self.assertTrue(system.any_installed(self.root))

    def test_uninstall_tells_about_reload_stub_and_the_user_backup(self):
        import contextlib
        import io

        self.user_file(".config/piigate/config.json", json.dumps({"consent": True}))
        self.assertEqual(self.install(), 0)
        self.assertTrue((self.home / ".config/piigate" / system.BACKUP_NAME).exists())
        out = io.StringIO()
        with contextlib.redirect_stderr(out), contextlib.redirect_stdout(out):
            self.assertEqual(system.uninstall(self.root, user=self.user), 0)
        text = out.getvalue()
        self.assertIn("/reload-plugins", text)
        self.assertIn("sudo rm -r /opt/piigate", text)
        self.assertIn(system.BACKUP_NAME, text)


class GuiDeps(unittest.TestCase):
    """The GUI libraries: probe, package manager table, wiring (never a real package manager)."""

    def run_deps(self, probes, managers=("/usr/bin/apt-get",), result=None, runtime=None):
        """probes: the successive answers of the probe; runtime: the successive lists of missing plugin tools (default:
        none missing); result: what the package command returns (or raises)."""
        answers = iter(probes)
        missing = iter(runtime if runtime is not None else [[]] * 4)
        self.said: list[str] = []
        calls: list[tuple] = []

        def fake_run(argv, **kw):
            calls.append((argv, kw))
            if isinstance(result, BaseException):
                raise result
            return subprocess.CompletedProcess(argv, result if result is not None else 0)

        with (
            unittest.mock.patch.object(system, "_gui_ok", lambda: next(answers)),
            unittest.mock.patch.object(system, "_runtime_missing", lambda: next(missing)),
            unittest.mock.patch.object(os.path, "exists", lambda p: p in managers),
            unittest.mock.patch.object(subprocess, "run", fake_run),
            unittest.mock.patch.object(system, "_say", self.said.append),
        ):
            try:
                system._install_deps()
            finally:
                self.calls = calls

    def test_already_ok_runs_nothing(self):
        self.run_deps([True])
        self.assertEqual(self.calls, [])

    def test_each_manager(self):
        expected = {
            "/usr/bin/apt-get": (["/usr/bin/apt-get", "install", "-y", "--no-install-recommends", "python3-gi", "gir1.2-gtk-4.0", "gir1.2-adw-1",
                                  "ripgrep", "poppler-utils"],
                                 {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}),
            "/usr/bin/dnf": (["/usr/bin/dnf", "install", "-y", "python3-gobject", "gtk4", "libadwaita", "ripgrep", "poppler-utils", "uv"], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}),
            "/usr/bin/pacman": (["/usr/bin/pacman", "-S", "--needed", "--noconfirm", "python-gobject", "gtk4", "libadwaita", "ripgrep", "poppler", "uv"],
                                {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}),
            "/usr/bin/zypper": (["/usr/bin/zypper", "--non-interactive", "install", "python3-gobject", "typelib-1_0-Gtk-4_0", "typelib-1_0-Adw-1",
                                  "ripgrep", "poppler-tools"],
                                {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}),
        }  # fmt: skip
        for binary, (argv, env) in expected.items():
            with self.subTest(binary):
                self.run_deps([False, True], managers=(binary,))
                self.assertEqual(len(self.calls), 1)
                got_argv, kw = self.calls[0]
                self.assertEqual(got_argv, argv)
                self.assertEqual(kw["env"], env)
                self.assertEqual(kw["timeout"], 900)
                self.assertIs(kw["stdin"], subprocess.DEVNULL)
                self.assertNotIn("capture_output", kw)
                self.assertNotIn("stdout", kw)
                self.assertFalse(kw.get("shell", False))

    def test_missing_plugin_tools_alone_run_the_manager(self):
        self.run_deps([True, True], managers=("/usr/bin/dnf",), runtime=[["rg"], []])
        self.assertEqual(len(self.calls), 1)
        self.assertIn("ripgrep", self.calls[0][0])

    def test_uv_not_packaged_is_only_a_note(self):
        self.run_deps([True, True], runtime=[["rg", "uv"], ["uv"]])
        self.assertEqual(len(self.calls), 1)
        self.assertTrue(any("docs.astral.sh/uv" in t for t in self.said))

    def test_plugin_tool_still_missing_raises(self):
        with self.assertRaises(system.InstallError) as cm:
            self.run_deps([True, True], runtime=[["pdftotext"], ["pdftotext"]])
        self.assertIn("pdftotext still missing", str(cm.exception))

    def test_runtime_probe_paths(self):
        seen = {}

        def which(tool, path=None):
            seen[tool] = path
            return None

        with (
            unittest.mock.patch.object(shutil, "which", which),
            unittest.mock.patch.object(os, "geteuid", lambda: 1000),
            unittest.mock.patch.object(os.path, "expanduser", lambda p: "/home/u"),
        ):
            self.assertEqual(system._runtime_missing(), ["rg", "pdftotext", "uv"])
        self.assertEqual(seen["rg"], "/usr/bin:/usr/local/bin:/bin")
        self.assertEqual(seen["uv"], "/usr/bin:/usr/local/bin:/bin:/home/u/.local/bin:/home/u/.cargo/bin")
        with (
            unittest.mock.patch.object(shutil, "which", which),
            unittest.mock.patch.object(os, "geteuid", lambda: 0),
            unittest.mock.patch.object(system, "_current_user", lambda: None),
        ):
            system._runtime_missing()
        self.assertEqual(seen["uv"], "/usr/bin:/usr/local/bin:/bin")

    def test_order_apt_first(self):
        self.run_deps([False, True], managers=("/usr/bin/dnf", "/usr/bin/apt-get"))
        self.assertEqual(self.calls[0][0][0], "/usr/bin/apt-get")

    def test_manager_failure_raises(self):
        for result in (100, subprocess.TimeoutExpired("x", 900), OSError(2, "gone")):
            with self.subTest(result=repr(result)), self.assertRaises(system.InstallError) as cm:
                self.run_deps([False], result=result)
            self.assertIn("gir1.2-adw-1", str(cm.exception))

    def test_still_missing_after_install_raises(self):
        with self.assertRaises(system.InstallError) as cm:
            self.run_deps([False, False])
        self.assertIn("still not importable", str(cm.exception))
        self.assertIn("libadwaita", str(cm.exception))

    def test_no_known_manager_raises_with_packages(self):
        with self.assertRaises(system.InstallError) as cm:
            self.run_deps([False], managers=())
        self.assertEqual(self.calls, [])
        for name in ("python3-gi", "gir1.2-adw-1", "python3-gobject", "libadwaita", "python-gobject", "typelib-1_0-Adw-1"):
            self.assertIn(name, str(cm.exception))

    def test_probe_command(self):
        seen = {}

        def fake_run(argv, **kw):
            seen.update(argv=argv, **kw)
            return subprocess.CompletedProcess(argv, 0)

        with unittest.mock.patch.object(subprocess, "run", fake_run):
            self.assertTrue(system._gui_ok())
        self.assertEqual(seen["argv"][:3], ["/usr/bin/python3", "-I", "-c"])
        self.assertEqual(seen["env"], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(seen["timeout"], 60)
        self.assertIn("Adw", seen["argv"][3])
        self.assertNotIn("init", seen["argv"][3])  # no display
        for bad in (subprocess.CompletedProcess([], 1),):
            with unittest.mock.patch.object(subprocess, "run", return_value=bad):
                self.assertFalse(system._gui_ok())
        for exc in (OSError(2, "no python"), subprocess.TimeoutExpired("x", 60)):
            with unittest.mock.patch.object(subprocess, "run", side_effect=exc):
                self.assertFalse(system._gui_ok())


class SystemMain(unittest.TestCase):
    def test_install_and_update_require_a_source(self):
        import system_main

        for argv in (["install", "1.2.3", "a" * 64, "2.0.0"], ["update", "1.2.3", "a" * 64], ["--documents", "/x", "uninstall"]):
            self.assertEqual(system_main.main(argv), 2, argv)
        self.assertEqual(system_main.main(["--source", "/tmp", "install", "1.2.3", "a" * 64]), 2)  # not this release's directory


class SystemCommand(unittest.TestCase):
    def test_agent_is_denied(self):
        import cli

        with unittest.mock.patch.dict(os.environ, {"CLAUDECODE": "1"}), unittest.mock.patch.object(cli, "_run_admin") as run:
            self.assertEqual(cli.main(["system", "uninstall"]), 4)
        run.assert_not_called()

    def test_update_builds_the_sudo_command(self):
        import cli

        argv = ["system", "update", "1.2.3", "a" * 64]
        with (
            unittest.mock.patch.object(cli, "_agent", lambda: False),
            unittest.mock.patch.object(config, "system_mode", lambda: True),
            unittest.mock.patch.object(cli, "_run_admin", return_value=True) as run,
        ):
            self.assertEqual(cli.main(argv), 0)
            self.assertEqual(run.call_args.args[1], ["/usr/bin/sudo", "-k", "-A", "--", "/opt/piigate/current/install/system.sh", "update", "1.2.3", "a" * 64])
            self.assertEqual(cli.main(["system", "update", "1.2.3", "short"]), 2)
            self.assertEqual(cli.main(["system", "install"]), 2)

    def test_extra_arguments_are_rejected_outside_system(self):
        import cli

        self.assertEqual(cli.main(["status", "extra", "more"]), 2)

    def test_not_installed(self):
        import cli

        with unittest.mock.patch.object(cli, "_agent", lambda: False), unittest.mock.patch.object(config, "system_mode", lambda: False):
            self.assertEqual(cli.main(["system", "uninstall"]), 1)



def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


class InstallerScripts(unittest.TestCase):
    """install/system.sh and install/user.sh as a user: what they do before any password or change."""

    SCRIPTS = Path(__file__).resolve().parent.parent / "install"

    def run_script(self, name: str, *args: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY")}
        return subprocess.run(["bash", str(self.SCRIPTS / name), *args], env=env, capture_output=True, text=True,
                              stdin=subprocess.DEVNULL, timeout=60, check=False)  # fmt: skip

    @unittest.skipIf(os.geteuid() == 0, "as root nothing is asked anyway")
    def test_system_sh_reports_a_bad_command_before_asking_for_a_password(self):
        res = self.run_script("system.sh", "instal", "1.0", "x")
        self.assertEqual(res.returncode, 2)
        self.assertIn("usage: system.sh", res.stderr)

    def test_user_sh_options(self):
        self.assertEqual(self.run_script("user.sh", "--help").returncode, 0)
        self.assertEqual(self.run_script("user.sh", "--nope").returncode, 2)
        self.assertEqual(self.run_script("user.sh", "--check", "extra").returncode, 2)

    def test_user_sh_installs_the_same_packages_as_system_mode(self):
        import re

        text = (self.SCRIPTS / "user.sh").read_text()
        found = re.findall(r'^    "(/usr/bin/[a-z-]+)\|[^|"]*\|(?:python3?) ([^"]*)"$', text, re.M)
        self.assertEqual([b for b, _ in found], [b for b, _, _ in system.GUI_PACKAGES])  # same order
        self.assertEqual({b: p.split() for b, p in found}, system.RUNTIME_PACKAGES)

    def test_user_sh_is_executable_and_checks_system_mode_first(self):
        text = (self.SCRIPTS / "user.sh").read_text()
        self.assertTrue(os.access(self.SCRIPTS / "user.sh", os.X_OK))
        self.assertLess(text.index("/etc/piigate/config.json"), text.index("claude plugin"))


if __name__ == "__main__":
    unittest.main()
