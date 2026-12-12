"""piigate settings schema tests — consistency with config.json, texts, validation and loosening direction."""

import json
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(ROOT / "lib"))

from piigate import schema  # noqa: E402

DEFAULTS = json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
DICT_KEYS = {"text.labels"}


def leaves(node: dict, prefix: str = "") -> set[str]:
    found = set()
    for k, v in node.items():
        if k.startswith("_"):
            continue
        key = f"{prefix}{k}"
        if isinstance(v, dict) and key not in DICT_KEYS:
            found |= leaves(v, key + ".")
        else:
            found.add(key)
    return found


class TestSchema(unittest.TestCase):
    def test_every_config_key_has_setting(self):
        missing = leaves(DEFAULTS) - set(schema.by_key())
        self.assertEqual(missing, set())

    def test_every_setting_exists_in_config(self):
        extra = set(schema.by_key()) - leaves(DEFAULTS)
        self.assertEqual(extra, set())

    def test_keys_unique_and_groups_known(self):
        self.assertEqual(len(schema.by_key()), len(schema.SETTINGS))
        groups = [g for g, _ in schema.GROUPS]
        self.assertEqual(groups, ["sources", "gate", "text", "engine", "ollama", "analysis", "anonymization",
                                  "sensors", "mail", "projects"])
        for s in schema.SETTINGS:
            self.assertIn(s.group, groups, s.key)

    def test_texts_both_languages(self):
        for s in schema.SETTINGS:
            for field in (s.title, s.help):
                self.assertEqual(set(field), {"pl", "en"}, s.key)
                self.assertTrue(all(field[lang].strip() for lang in ("pl", "en")), s.key)
        for _, title in schema.GROUPS:
            self.assertTrue(title["pl"] and title["en"])

    def test_kinds_and_directions_known(self):
        kinds = {"bool", "int", "float", "str", "path", "path_list", "str_list", "regex_list", "choice", "argv", "url",
                 "dict", "tool_list"}
        directions = {"adds", "lower_stricter", "higher_stricter", "false_stricter", "true_stricter", "root_only"}
        for s in schema.SETTINGS:
            self.assertIn(s.kind, kinds, s.key)
            self.assertIn(s.direction, directions, s.key)
            if s.kind == "choice":
                self.assertTrue(s.choices, s.key)

    def test_validate_defaults_ok(self):
        self.assertEqual(schema.validate(DEFAULTS), [])

    def test_validate_rejects(self):
        cases = [
            ({"engine": {"threshold": 1.5}}, "engine.threshold"),
            ({"ollama": {"url": "http://10.0.0.1:11434"}}, "ollama.url"),
            ({"sources": {"commands": ["("]}}, "sources.commands"),
            ({"sources": {"directories": ["rel/path"]}}, "sources.directories"),
            ({"consent": "yes"}, "consent"),
            ({"engine": {"mode": "cloud"}}, "engine.mode"),
            ({"engine": {"timeout_s": True}}, "engine.timeout_s"),
            ({"analysis": {"agent_command": "not-a-list"}}, "analysis.agent_command"),
            ({"no_such_key": 1}, "no_such_key"),
            ({"project_directories": {"sensitive": "../x"}}, "project_directories.sensitive"),
        ]
        for patch, key in cases:
            errors = schema.validate(patch)
            self.assertTrue(errors, patch)
            self.assertTrue(any(key in e for e in errors), (patch, errors))

    def test_validate_rejects_an_object_for_a_scalar_key(self):
        """M7: `{}` (or any object) where a setting expects a value is an error, not an empty subtree."""
        for patch, key in (
            ({"consent": {}}, "consent"),
            ({"sources": {"content_check": {"limit_mb": {}}}}, "sources.content_check.limit_mb"),
            ({"protected": {}}, "protected"),
            ({"engine": {"threshold": {"x": 1}}}, "engine.threshold"),
            ({"no_such_group": {}}, "no_such_group"),
        ):
            errors = schema.validate(patch)
            self.assertTrue(any(e.startswith(key + ":") for e in errors), (patch, errors))
        self.assertEqual(schema.validate({"sources": {}, "text": {"labels": {}}}), [])  # an empty group / a dict setting

    def test_validate_rejects_non_finite_numbers(self):
        for bad in (float("nan"), float("inf"), float("-inf")):
            self.assertTrue(schema.validate({"engine": {"threshold": bad}}), bad)
            self.assertTrue(schema.validate({"engine": {"timeout_s": bad}}), bad)

    def test_regex_list_rejects_expensive_pattern(self):
        errors = schema.validate({"sources": {"commands": ["(a+)+$"]}})
        self.assertTrue(any("sources.commands" in e for e in errors), errors)
        errors = schema.validate({"mail_mcp": ["(a+)+$"]})
        self.assertTrue(any("mail_mcp" in e for e in errors), errors)

    def test_validate_accepts_valid_values(self):
        ok = {
            "ollama": {"url": "http://127.0.0.1:11434"},
            "engine": {"container_url": "http://[::1]:8719", "threshold": 0.5},
            "sources": {"directories": ["~/x", "{documents}/y", "/abs"], "commands": ["\\bssh\\b.*psql"]},
            "analysis": {"agent_command": ["/usr/bin/agent", "--x"]},
            "anonymization": {"mail_mcp": [["/a", "b"], ["/c"]]},
        }
        self.assertEqual(schema.validate(ok), [])

    def test_get_and_set_copy(self):
        cfg = {"engine": {"threshold": 0.3}}
        new = schema.set_(cfg, "engine.threshold", 0.4)
        self.assertEqual(schema.get(new, "engine.threshold"), 0.4)
        self.assertEqual(schema.get(cfg, "engine.threshold"), 0.3)
        self.assertIsNone(schema.get(cfg, "engine.mode"))
        self.assertEqual(schema.get(schema.set_({}, "sensors.pesel", False), "sensors.pesel"), False)

    def test_unfiltered_tools_is_a_list_of_objects(self):
        good = [
            {"name": "lokalny-agent", "commands": ["lokalny-agent"], "mcp_tools": "^mcp__.*lokalny-agent.*__",
             "dir_option": "--katalog", "dir_param": "katalog", "deny_options": {"--profil": ["phi", "piigate"]}},
            {"name": "gemini", "commands": ["zapytaj-gemini", "agy"], "mcp_tools": "^mcp__.*ai-lokalne_gemini__",
             "dir_option": "--katalog", "dir_param": "katalog"},
        ]
        self.assertEqual(schema.validate({"unfiltered_tools": good}), [])
        self.assertEqual(schema.validate({"unfiltered_tools": []}), [])
        self.assertEqual(schema.validate({"unfiltered_tools": [{"commands": []}]}), [])
        # `commands` is optional, as in gate.unfiltered_tools: an MCP-only entry
        self.assertEqual(schema.validate({"unfiltered_tools": [{"name": "m", "mcp_tools": "^mcp__x__"}]}), [])
        self.assertEqual(schema.by_key()["unfiltered_tools"].kind, "tool_list")

    def test_unfiltered_tools_wrong_shapes(self):
        ok = {"name": "x", "commands": ["x"]}
        bad = {
            "string item": ["x"],
            "commands not a list": [{"commands": "x"}],
            "empty command": [{"commands": [""]}],
            "unknown field": [{**ok, "extra": 1}],
            "mcp_tools not a string": [{**ok, "mcp_tools": 5}],
            "invalid regex": [{**ok, "mcp_tools": "("}],
            "empty name": [{**ok, "name": ""}],
            "dir_option not a string": [{**ok, "dir_option": 1}],
            "dir_param empty": [{**ok, "dir_param": ""}],
            "deny_options not an object": [{**ok, "deny_options": ["--x"]}],
            "deny_options values not a list": [{**ok, "deny_options": {"--x": "phi"}}],
            "deny_options value not a string": [{**ok, "deny_options": {"--x": [1]}}],
            "not a list": {"commands": []},
        }
        for name, value in bad.items():
            errors = schema.validate({"unfiltered_tools": value})
            self.assertTrue(any("unfiltered_tools" in e for e in errors), (name, errors))

    def test_unfiltered_tools_redos_regex(self):
        entry = {"commands": ["x"], "mcp_tools": "(a+)+$"}
        self.assertTrue(schema.validate({"unfiltered_tools": [entry]}))
        self.assertEqual(schema.validate({"unfiltered_tools": [entry]}, probe=False), [])  # the root-owned file: no probe

    def test_is_loosening(self):
        L = schema.is_loosening
        self.assertTrue(L("consent", False, True))
        self.assertFalse(L("consent", True, False))
        self.assertTrue(L("engine.threshold", 0.3, 0.4))
        self.assertFalse(L("engine.threshold", 0.4, 0.3))
        nan, inf = float("nan"), float("inf")
        for bad in (nan, inf, -inf, None, "0.1", True):
            self.assertTrue(L("engine.threshold", 0.3, bad), bad)
            self.assertTrue(L("engine.threshold", bad, 0.3), bad)
            self.assertTrue(L("sources.public_repo_min_age_h", 24, bad), bad)
        self.assertFalse(L("engine.threshold", 0.3, 0.3))
        self.assertFalse(L("consent", True, True))
        self.assertTrue(L("consent", None, True))
        self.assertTrue(L("sources.directories", ["/a"], None))
        # a disabled content check, a file over the limit and too many matches are denied: raising/enabling loosens
        self.assertTrue(L("sources.content_check.enabled", False, True))
        self.assertFalse(L("sources.content_check.enabled", True, False))
        for key in ("sources.content_check.limit_mb", "sources.content_check.max_files"):
            self.assertTrue(L(key, 10, 20), key)
            self.assertFalse(L(key, 10, 5), key)
        self.assertTrue(L("sources.public_repo_min_age_h", 24, 1))
        self.assertFalse(L("sources.public_repo_min_age_h", 24, 48))
        self.assertTrue(L("sensors.pesel", True, False))
        self.assertFalse(L("sensors.pesel", False, True))
        self.assertFalse(L("sources.directories", ["/a"], ["/a", "/b"]))
        self.assertTrue(L("sources.directories", ["/a", "/b"], ["/a"]))
        for key in ("sources.exempt_directories", "unfiltered_tools", "engine.mode", "ollama.url"):
            self.assertEqual(schema.by_key()[key].direction, "root_only", key)
        self.assertTrue(L("unfiltered_tools", [], ["x"]))
        self.assertTrue(L("engine.mode", "local", "container"))  # any change of a root-only key counts
        self.assertFalse(L("engine.mode", "local", "local"))
        self.assertTrue(L("no.such.key", 1, 1))  # unknown key: safe default


if __name__ == "__main__":
    unittest.main()
