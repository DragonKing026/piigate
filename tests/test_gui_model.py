"""Settings window model tests (no gi): edit state, operations, differences, restore plan, history reading, limits.
Synthetic data only; SYSTEM_DIR is a temporary directory."""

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

from piigate import admin, config, schema  # noqa: E402
from piigate.gui import model  # noqa: E402

DEFAULTS = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
UID = os.getuid()


class TestEditor(unittest.TestCase):
    def setUp(self):
        self.ed = model.Editor(DEFAULTS)

    def test_no_edit_no_ops(self):
        self.assertEqual((self.ed.changed(), self.ed.ops(), self.ed.diff()), ([], [], []))

    def test_switch_is_one_op(self):
        self.ed.set("consent", not DEFAULTS["consent"])
        self.assertEqual(self.ed.changed(), ["consent"])
        self.assertEqual(admin.format_ops(self.ed.ops()), [f"consent={str(not DEFAULTS['consent']).lower()}"])

    def test_set_back_is_no_change(self):
        self.ed.set("consent", not DEFAULTS["consent"])
        self.ed.set("consent", DEFAULTS["consent"])
        self.assertEqual(self.ed.ops(), [])

    def test_add_then_remove_same_path_is_nothing(self):
        orig = list(DEFAULTS["sources"]["directories"])
        self.ed.set("sources.directories", [*orig, "~/Docs/Client X"])
        self.assertEqual(admin.format_ops(self.ed.ops()), ["sources.directories+=~/Docs/Client X"])
        self.ed.set("sources.directories", orig)
        self.assertEqual(self.ed.ops(), [])

    def test_list_remove_and_add(self):
        orig = list(DEFAULTS["sources"]["directories"])
        self.ed.set("sources.directories", [*orig[1:], "~/new"])
        self.assertEqual(admin.format_ops(self.ed.ops()), [f"sources.directories-={orig[0]}", "sources.directories+=~/new"])

    def test_path_with_space_survives_the_helper_syntax(self):
        self.ed.set("sources.directories", [*DEFAULTS["sources"]["directories"], "~/My Docs/a=b"])
        ops = self.ed.ops()
        self.assertEqual(admin.parse_ops(admin.format_ops(ops)), ops)

    def test_number_dict_and_choice(self):
        self.ed.set("engine.threshold", 0.35)
        self.ed.set("text.dates", "birth")
        self.ed.set("text.labels", {"a": "B"})
        got = admin.format_ops(self.ed.ops())
        self.assertIn("engine.threshold=0.35", got)
        self.assertIn("text.dates=birth", got)
        self.assertIn('text.labels={"a":"B"}', got)
        self.assertEqual(admin.parse_ops(got), self.ed.ops())

    def test_tool_list_is_json_text(self):
        value = [{"name": "t", "commands": ["t"], "deny_options": {"--p": ["phi"]}}]
        self.ed.set("unfiltered_tools", value)
        got = admin.format_ops(self.ed.ops())
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0].startswith("unfiltered_tools=["), got)
        self.assertEqual(admin.parse_ops(got), self.ed.ops())
        self.assertEqual(admin.apply_ops({}, admin.parse_ops(got))["unfiltered_tools"], value)

    def test_diff_marks_loosening(self):
        self.assertTrue(DEFAULTS["text"]["drugs"])
        self.ed.set("text.drugs", False)  # masking off
        (d,) = self.ed.diff()
        self.assertEqual((d["key"], d["old"], d["new"], d["loosening"]), ("text.drugs", True, False, True))

    def test_diff_tightening_not_loosening(self):
        self.ed.set("consent", False)  # no question, a plain denial: stricter
        self.assertFalse(self.ed.diff()[0]["loosening"])
        self.ed.reset()
        self.ed.set("engine.threshold", 0.1)
        (d,) = self.ed.diff()
        self.assertFalse(d["loosening"])

    def test_removing_list_item_is_loosening(self):
        self.ed.set("sources.directories", DEFAULTS["sources"]["directories"][1:])
        self.assertTrue(self.ed.diff()[0]["loosening"])

    def test_reset(self):
        self.ed.set("consent", False)
        self.ed.reset()
        self.assertEqual((self.ed.changed(), self.ed.get("consent")), ([], DEFAULTS["consent"]))

    def test_rebase_after_save(self):
        self.ed.set("consent", False)
        self.ed.rebase(self.ed.values())
        self.assertEqual(self.ed.changed(), [])
        self.assertFalse(self.ed.get("consent"))

    def test_unknown_key_refused(self):
        with self.assertRaises(KeyError):
            self.ed.set("nope", 1)


class TestSystemFiles(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="piigate-gui-test-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.system = self.dir / "piigate"
        (self.system / "historia").mkdir(parents=True)
        for p in (self.system, self.system / "historia"):
            os.chmod(p, 0o755)
        for p in (unittest.mock.patch.object(config, "SYSTEM_DIR", self.system),
                  unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", UID)):  # fmt: skip
            p.start()
            self.addCleanup(p.stop)

    def put(self, rel: str, data, mode: int = 0o644):
        path = self.system / rel
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        os.chmod(path, mode)

    def test_load_state_merges_defaults(self):
        self.put("config.json", {"consent": False})
        st = model.load_state()
        self.assertEqual(st["overrides"], {"consent": False})
        self.assertFalse(schema.get(st["effective"], "consent"))
        self.assertEqual(schema.get(st["effective"], "tables.sample_rows"), DEFAULTS["tables"]["sample_rows"])

    def test_refuses_foreign_owner_symlink_fifo_and_big_files(self):
        self.put("config.json", {})
        with unittest.mock.patch.object(config, "SYSTEM_OWNER_UID", UID + 1), self.assertRaises(ValueError):
            model.read_root_json(self.system / "config.json")
        (self.system / "link.json").symlink_to(self.system / "config.json")
        with self.assertRaises(ValueError):
            model.read_root_json(self.system / "link.json")
        os.mkfifo(self.system / "fifo.json")
        with self.assertRaises(ValueError):
            model.read_root_json(self.system / "fifo.json")
        self.put("big.json", " " * (model.MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            model.read_root_json(self.system / "big.json")
        self.put("group.json", {}, 0o666)
        with self.assertRaises(ValueError):
            model.read_root_json(self.system / "group.json")

    def test_history_newest_first_with_copy_flag(self):
        lines = [
            {"id": "20261211-210200", "time": "2026-12-11T21:02:00+0100", "uid": 1, "description": "x", "ops": ["consent=false"]},
            {"id": "20261212-101400", "time": "2026-12-12T10:14:00+0100", "uid": 1, "description": "", "ops": ["a=1", "b=2"], "restored": "20261211-210200"},
            "garbage line",
            {"id": "../evil", "time": "t", "ops": []},
        ]
        self.put("historia/dziennik.jsonl", "\n".join(x if isinstance(x, str) else json.dumps(x) for x in lines) + "\n")
        self.put("historia/20261211-210200.json", {"consent": True})
        self.put("historia/20261212-101400.json", "")  # a marker, nothing to restore
        got = model.history()
        self.assertEqual([e["id"] for e in got], ["20261212-101400", "20261211-210200"])
        self.assertEqual([e["restorable"] for e in got], [False, True])
        self.assertEqual(got[0]["restored"], "20261211-210200")

    def test_history_missing_is_empty(self):
        self.assertEqual(model.history(), [])

    def test_restore_plan_matches_the_helper(self):
        self.put("config.json", {"consent": False, "engine": {"threshold": 0.2}})
        self.put("historia/20261211-210200.json", {"consent": True})
        plan = model.restore_plan("20261211-210200")
        defaults = json.loads(config.DEFAULT_CONFIG.read_text(encoding="utf-8"))
        self.assertEqual(plan["expected"], admin.config_diff({"consent": False, "engine": {"threshold": 0.2}}, {"consent": True}, defaults))
        self.assertEqual(sorted(d["key"] for d in plan["diff"]), ["consent", "engine.threshold"])
        by = {d["key"]: d for d in plan["diff"]}
        self.assertTrue(by["consent"]["loosening"])  # false -> true: a question instead of a plain denial
        self.assertTrue(by["engine.threshold"]["loosening"])  # 0.2 -> 0.3: a higher threshold masks less

    def test_restore_plan_refuses_bad_ids_and_empty_copies(self):
        self.put("config.json", {})
        self.put("historia/20261211-210200.json", "")
        for bad in ("../x", "p-1", "20261211-210200"):
            with self.assertRaises(ValueError):
                model.restore_plan(bad)


class TestLimits(unittest.TestCase):
    def test_too_many_ops(self):
        argv = ["sudo", "-k", "-A", "--", "/admin", "set"] + [f"consent={i}" for i in range(admin.MAX_OPS + 1)]
        self.assertIn(str(admin.MAX_OPS), model.too_big(len(argv) - 6, argv))

    def test_big_argv(self):
        argv = ["sudo", "-k", "-A", "--", "/admin", "set", "x" * (admin.MAX_ARGV_BYTES + 1)]
        self.assertIsNotNone(model.too_big(1, argv))

    def test_ok(self):
        self.assertIsNone(model.too_big(2, ["sudo", "-k", "-A", "--", "/admin", "set", "a=1", "b=2"]))

    def test_restore_argv(self):
        argv = model.restore_argv("20261211-210200", ["consent=true"], "back")
        self.assertEqual(argv[:4], ["/usr/bin/sudo", "-k", "-A", "--"])
        self.assertEqual(argv[5:], ["restore", "20261211-210200", "consent=true", "--opis", "back"])

    def test_description_checked_like_the_helper(self):
        self.assertIsNone(model.description_problem("new client — exports"))
        self.assertIsNotNone(model.description_problem("bad\x00text"))
        self.assertIsNotNone(model.description_problem("x" * 301))


class TestDiffLines(unittest.TestCase):
    def test_scalar_and_list(self):
        ed = model.Editor(DEFAULTS)
        ed.set("consent", False)
        ed.set("sources.directories", [*DEFAULTS["sources"]["directories"][1:], "~/new"])
        by = {d["key"]: model.diff_lines(d) for d in ed.diff()}
        self.assertEqual(by["consent"], ["− on", "+ off"])
        self.assertEqual(by["sources.directories"], [f"− {DEFAULTS['sources']['directories'][0]}", "+ ~/new"])

    def test_search(self):
        s = schema.by_key()["consent"]
        self.assertTrue(model.matches(s, "ZGOD"))
        self.assertTrue(model.matches(s, "consent"))
        self.assertFalse(model.matches(s, ""))
        self.assertFalse(model.matches(s, "zzz"))


class TestTexts(unittest.TestCase):
    def test_language_from_locale(self):
        with unittest.mock.patch.dict(os.environ, {"LC_ALL": "", "LC_MESSAGES": "pl_PL.UTF-8", "LANG": "en_US.UTF-8"}):
            self.assertEqual(model.lang(), "pl")
        with unittest.mock.patch.dict(os.environ, {"LC_ALL": "", "LC_MESSAGES": "", "LANG": "pl_PL.UTF-8"}):
            self.assertEqual(model.lang(), "pl")
        with unittest.mock.patch.dict(os.environ, {"LC_ALL": "", "LC_MESSAGES": "", "LANG": "C"}):
            self.assertEqual(model.lang(), "en")

    def test_every_text_has_both_languages(self):
        for key, pair in model.TEXTS.items():
            self.assertEqual(sorted(pair), ["en", "pl"], key)

    def test_effect_for_every_direction(self):
        for s in schema.SETTINGS:
            self.assertTrue(model.effect(s)["en"])


class TestCountsAndEffects(unittest.TestCase):
    def pl(self, n):
        with unittest.mock.patch.dict(os.environ, {"LC_ALL": "pl_PL.UTF-8"}):
            return model.n_settings(n)

    def test_polish_plural(self):
        got = {n: self.pl(n) for n in (1, 2, 4, 5, 12, 14, 22, 25)}
        self.assertEqual(got, {1: "1 ustawienie", 2: "2 ustawienia", 4: "4 ustawienia", 5: "5 ustawień",
                               12: "12 ustawień", 14: "14 ustawień", 22: "22 ustawienia", 25: "25 ustawień"})  # fmt: skip

    def test_english_plural(self):
        with unittest.mock.patch.dict(os.environ, {"LC_ALL": "en_US.UTF-8"}):
            self.assertEqual((model.n_settings(1), model.n_settings(3)), ("1 setting", "3 settings"))

    def test_history_counts_settings_not_ops(self):
        self.assertEqual(model.op_keys(["a.b-=x", "a.b+=y", "consent=true"]), 2)

    def test_effect_texts_are_true(self):
        by = schema.by_key()
        with unittest.mock.patch.dict(os.environ, {"LC_ALL": "en_US.UTF-8"}):
            consent = model.effect(by["consent"])["en"]  # loosening: false -> true
            self.assertNotIn("off", consent)
            self.assertIn("question", consent)
            self.assertEqual(model.effect(by["text.drugs"])["en"], "Switches a protection off.")  # true -> false
            self.assertNotIn("off", model.effect(by["sources.only_phi_projects"])["en"])
            self.assertNotIn("off", model.effect(by["sources.content_check.enabled"])["en"])

    def test_limit_message_mentions_operations(self):
        argv = ["sudo", "-k", "-A", "--", "/admin", "set"] + ["x=1"] * 30
        with unittest.mock.patch.dict(os.environ, {"LC_ALL": "en_US.UTF-8"}):
            self.assertIn("operations", model.too_big(30, argv))

    def test_worker_survives_exceptions(self):
        def boom():
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")

        out = model.run_guarded(boom)
        self.assertEqual(out, "unavailable")
        self.assertIn("UnicodeDecodeError", out.detail)
        self.assertEqual(model.run_guarded(lambda: "granted"), "granted")


class TestCli(unittest.TestCase):
    def test_agent_is_refused_before_gi_is_imported(self):
        import io
        from contextlib import redirect_stderr

        import cli

        err = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"CLAUDECODE": "1"}), redirect_stderr(err):
            code = cli.main(["settings"])
        self.assertEqual(code, 4)
        self.assertIn("AI agent", err.getvalue())

    def test_gate_modules_do_not_import_gi(self):
        import subprocess

        code = f"import sys; sys.path.insert(0, {str(ROOT / 'lib')!r}); import cli, piigate.gate; print('gi' in sys.modules)"
        out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True)
        self.assertEqual(out.stdout.strip(), "False")


class TestRenderer(unittest.TestCase):
    """The window draws text with cairo (no glyph atlas: stray pixels of other glyphs in GTK 4.22), unless overridden."""

    def _renderer(self, env):
        import subprocess

        code = f"import os, sys; sys.path.insert(0, {str(ROOT / 'lib')!r}); import piigate.gui; print(os.environ['GSK_RENDERER'])"
        clean = {k: v for k, v in os.environ.items() if k != "GSK_RENDERER"}
        out = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True, env={**clean, **env})
        return out.stdout.strip()

    def test_cairo_by_default(self):
        self.assertEqual(self._renderer({}), "cairo")

    def test_explicit_renderer_wins(self):
        self.assertEqual(self._renderer({"GSK_RENDERER": "vulkan"}), "vulkan")


if __name__ == "__main__":
    unittest.main()
