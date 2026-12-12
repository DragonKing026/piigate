"""Settings window smoke test: builds the window (never shown) on a temporary SYSTEM_DIR. Skipped without PyGObject,
GTK 4 / libadwaita or a display."""

import json
import os
import shutil
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(ROOT / "lib"))

from piigate import config, schema  # noqa: E402

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
    from gi.repository import Adw, Gtk  # noqa: E402
except (ImportError, ValueError):
    gi = None

UID = os.getuid()


@unittest.skipIf(gi is None, "PyGObject / GTK 4 / libadwaita missing")
class TestWindow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) or not Gtk.init_check():
            raise unittest.SkipTest("no display")
        Adw.init()
        cls.app = Adw.Application(application_id="io.github.dragonking026.piigate.smoke")
        cls.app.register(None)  # emits "startup": windows may be added

    def setUp(self):
        self.system = Path(tempfile.mkdtemp(prefix="piigate-gui-smoke-")) / "piigate"
        self.addCleanup(shutil.rmtree, self.system.parent, ignore_errors=True)
        (self.system / "historia").mkdir(parents=True)
        os.chmod(self.system, 0o755)
        os.chmod(self.system / "historia", 0o755)
        (self.system / "config.json").write_text(json.dumps({"consent": False}), encoding="utf-8")
        os.chmod(self.system / "config.json", 0o644)
        for p in (unittest.mock.patch.object(config, "SYSTEM_DIR", self.system),
                  unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", UID)):  # fmt: skip
            p.start()
            self.addCleanup(p.stop)
        p = unittest.mock.patch("piigate.system.checks", return_value=[])  # the host's installation is not under test
        p.start()
        self.addCleanup(p.stop)

    def window(self):
        from piigate.gui import window

        argv = lambda ops, note: ["true"]  # noqa: E731 — never run: no button is pressed
        return window.SettingsWindow(self.app, argv, {})

    def test_every_group_and_history_build(self):
        win = self.window()
        self.assertFalse(win.read_only)
        for key, _ in schema.GROUPS:
            win.select(key)
        win.select("history")
        win.show_search("zgod")
        win.show_search("nothing-matches-this")

    def test_editing_shows_the_bar_and_discard_clears_it(self):
        win = self.window()
        win.select("gate")
        win.editor.set("consent", True)
        win.on_change()
        self.assertTrue(win.bar.get_revealed())
        win.discard()
        self.assertFalse(win.bar.get_revealed())
        self.assertEqual(win.editor.ops(), [])

    def test_without_system_mode_it_is_read_only(self):
        (self.system / "config.json").unlink()
        win = self.window()
        self.assertTrue(win.read_only)
        self.assertTrue(win.banner.get_revealed())
        win.editor.set("consent", True)
        win.on_change()
        self.assertFalse(win.bar.get_revealed())

    def test_restore_preview_builds_the_helper_command(self):
        (self.system / "historia" / "20261211-210200.json").write_text("{}", encoding="utf-8")
        os.chmod(self.system / "historia" / "20261211-210200.json", 0o644)
        win = self.window()
        with unittest.mock.patch.object(win, "_dialog") as dialog:
            win.restore_preview("20261211-210200")
        title, _action, diff, make_argv, _done, n = dialog.call_args.args
        self.assertEqual((n, [d["key"] for d in diff]), (1, ["consent"]))
        self.assertEqual(make_argv("back")[5:], ["restore", "20261211-210200", "consent=true", "--opis", "back"])

    def test_close_asks_only_with_unsaved_edits(self):
        win = self.window()
        self.assertFalse(win._close_requested(win))
        win.editor.set("consent", True)
        with unittest.mock.patch.object(Adw.AlertDialog, "present") as present:
            self.assertTrue(win._close_requested(win))
        present.assert_called_once()
        win.force_close = True
        self.assertFalse(win._close_requested(win))

    def test_edits_are_locked_while_saving(self):
        win = self.window()
        win.editor.set("consent", True)
        with unittest.mock.patch("piigate.consent.askpass", return_value="/x"), unittest.mock.patch("threading.Thread"):
            win._start(["a", "b", "c", "d", "set", "consent=true"], "", "ok", 1)
        self.assertTrue(win.busy)
        self.assertFalse(win.content.get_sensitive())

    def test_too_many_changes_do_not_call_sudo(self):
        win = self.window()
        win.editor.set("sources.directories", [f"/d{i}" for i in range(40)])
        with unittest.mock.patch("piigate.consent.run_privileged") as run:
            win.preview()
        run.assert_not_called()
        self.assertTrue(win.banner.get_revealed())


if __name__ == "__main__":
    unittest.main()
