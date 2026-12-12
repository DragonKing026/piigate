#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11,<3.15"
# dependencies = ["mcp>=2.3,<3"]
# ///
"""Tests of the piigate MCP server — on SYNTHETIC data only (fixtures.py). Run: tests/uruchom.sh

The server is started as Claude Code starts it (stdio, `uv run --script`) and called with an MCP client. Checked: no
originals in results (text and structuredContent), denial of paths outside the sensitive directories, of filter files
and symlinks. The analysis model is replaced by a fake agent command. Most tests use the container engine (Presidio at
engine.container_url); TestLocalEngine starts the server in local mode with the test-only fake analyzer
(PIIGATE_FAKE_ENGINE=1) and talks to it through the socket the way the hooks do.
"""

import asyncio
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# Git in the tests must never read the user's or the system's git config (signing through an agent would block forever).
os.environ["GIT_CONFIG_GLOBAL"] = os.devnull
os.environ["GIT_CONFIG_NOSYSTEM"] = "1"

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(ROOT / "lib"))
sys.path.insert(0, str(TESTS_DIR))

TMP = Path(tempfile.mkdtemp(prefix="piigate-mcp-"))
os.environ["PIIGATE_DATA_DIR"] = str(TMP / "dane-filtra")
os.environ["PIIGATE_CONFIG_DIR"] = str(TMP / "konfiguracja")

import fixtures as dt
from piigate import config, engines
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SENSITIVE = TMP / "sensitive"
ANONYMIZED = TMP / "anonymized"
FILES = dt.write_all(SENSITIVE / "project")
VALUES = dt.values()
CONTAINER = {"mode": "container"}  # most tests: Presidio container at the default engine.container_url
PRESIDIO = engines.presidio_health({**config.load(), "engine": {**config.load()["engine"], **CONTAINER}}, timeout_s=150)
PRESIDIO = PRESIDIO.startswith("running")
FAKE_MESSAGE_ID = "fake-1.Xq7f3k2LmZ9a@mailer.przyklad-firma.test"  # as in fake_mail_mcp.py
FAKE_FOLDER = "imap://rozliczenia%40przyklad-firma.test@mail.przyklad-firma.test/INBOX"
PIIGATE_SERVER = ["uv", "run", "--quiet", "--script", str(ROOT / "server.py")]


def leaks(text: str) -> list[str]:
    return [w for w in VALUES if w in text]


def fake_agent(response: dict) -> Path:
    """Fake analysis agent: saves stdin (what the model would get) and prints JSON — the "model" leaks the data."""
    script = TMP / "fake-agent"
    script.write_text(
        f"#!/usr/bin/env bash\ncat > {TMP / 'fake-agent-input.txt'}\ncat <<'END'\n"
        f"{json.dumps(response, ensure_ascii=False)}\nEND\n",
        encoding="utf-8",
    )
    script.chmod(0o700)
    return script


def configure() -> None:
    p = dt.PATIENTS
    agent = fake_agent(
        {
            "sensitive_data": [{"category": "PESEL", "where": f"mail od {p[2]['surname']}", "count": 2}],
            "columns_to_mask": [],
            "fragments_to_mask": [{"text": p[1]["surname"], "type": "PERSON"}],
            "summary": f"Pani {p[0]['first_name']} {p[0]['surname']}, PESEL {p[0]['pesel']}, tel. {p[2]['phone']}.",
            "answer": f"Dotyczy {p[1]['first_name']} {p[1]['surname']} — 2 recepty.",
        }
    )
    folder = Path(os.environ["PIIGATE_CONFIG_DIR"])
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "config.json").write_text(
        json.dumps(
            {
                "engine": CONTAINER,
                "sources": {"directories": [str(SENSITIVE)]},
                "analysis": {"agent_command": [str(agent)]},
                "anonymization": {
                    "directory": str(ANONYMIZED),
                    "mail_mcp": ["python3", "-I", str(TESTS_DIR / "fake_mail_mcp.py")],
                },
            }
        ),
        encoding="utf-8",
    )


async def _session(server: list[str], calls: list[tuple[str, dict]], env: dict | None = None) -> list:
    # outside any repo and session dir — otherwise copies would go to <project>/Anonymized-data
    env_vars = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
    params = StdioServerParameters(
        command=server[0], args=server[1:], env={**env_vars, **(env or {})}, cwd=str(TMP)
    )
    async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
        await s.initialize()
        results = [await s.list_tools()]
        for name, arguments in calls:
            results.append(await s.call_tool(name, arguments))
        return results


def session(server: list[str], calls: list[tuple[str, dict]], env: dict | None = None) -> list:
    return asyncio.run(_session(server, calls, env))


def text(result) -> str:
    return "".join(c.text for c in result.content if getattr(c, "type", "") == "text")


def whole(result) -> str:
    return text(result) + json.dumps(result.structured_content or {}, ensure_ascii=False)


class TestPiigateServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        configure()

    def test_tools(self):
        (file_list,) = session(PIIGATE_SERVER, [])
        names = {t.name for t in file_list.tools}
        self.assertEqual(
            names, {"piigate_analyze", "piigate_anonymize", "piigate_show", "piigate_list", "piigate_search", "piigate_mail_get"}
        )

    @unittest.skipUnless(PRESIDIO, "the Presidio container is not reachable")
    def test_no_originals_in_result(self):
        _, file_list, show, show_number, anon, analysis, mail_query = session(
            PIIGATE_SERVER,
            [
                ("piigate_list", {"directory": str(SENSITIVE / "project")}),
                ("piigate_show", {"path": str(FILES["xlsx"])}),
                ("piigate_show", {"path": str(SENSITIVE / "project"), "number": 1}),
                ("piigate_anonymize", {"path": str(FILES["csv"]), "mask_columns": ["Lek"]}),
                ("piigate_analyze", {"path": str(FILES["eml"]), "question": "Kogo dotyczy?"}),
                ("piigate_analyze", {"mail_query": "Recepty", "question": "Czego chce nadawca?"}),
            ],
        )
        for name, w in [("list", file_list), ("show", show), ("show number", show_number), ("anonymize", anon),
                         ("analyze", analysis), ("mail_query", mail_query)]:
            with self.subTest(name):
                self.assertFalse(w.is_error, text(w))
                self.assertEqual(leaks(whole(w)), [])
        d = analysis.structured_content
        self.assertIn("## Summary", text(analysis))
        self.assertEqual(d["model"]["sensitive_data"][0]["count"], 2)
        self.assertIsInstance(d["time_s"], float)
        self.assertTrue(d["copies"]["files"])
        for p in Path(d["copies"]["directory"]).iterdir():  # copies on disk carry no originals either
            self.assertEqual(leaks(p.name + p.read_text(encoding="utf-8")), [], p.name)
        self.assertTrue(Path(anon.structured_content["directory"]).is_relative_to(ANONYMIZED))
        # the model got the original (through the agent's stdin), the caller did not
        self.assertIn(dt.PATIENTS[0]["pesel"], (TMP / "fake-agent-input.txt").read_text(encoding="utf-8"))

    def test_path_denials(self):
        regular_file = TMP / "zwykly.txt"
        regular_file.write_text("x")
        secret = TMP / "key"
        secret.write_text("tajne")
        symlink = SENSITIVE / "dowiazanie.csv"
        symlink.unlink(missing_ok=True)
        symlink.symlink_to(secret)
        pseudonym_map = Path(os.environ["PIIGATE_DATA_DIR"]) / "map.sqlite"
        cfg = Path(os.environ["PIIGATE_CONFIG_DIR"]) / "config.json"
        cases = [
            ("piigate_show", {"path": str(regular_file)}),
            ("piigate_show", {"path": "projekt/recepty.csv"}),
            ("piigate_show", {"path": str(symlink)}),
            ("piigate_show", {"path": str(cfg)}),
            ("piigate_show", {"path": str(pseudonym_map)}),
            ("piigate_list", {"directory": str(TMP)}),
            ("piigate_anonymize", {"path": str(FILES["csv"]), "output_dir": str(TMP / "gdziekolwiek")}),
            ("piigate_analyze", {"path": str(FILES["csv"]), "mail_query": "Recepty"}),
            ("piigate_analyze", {}),
            ("piigate_analyze", {"path": "/etc/passwd"}),
        ]
        results = session(PIIGATE_SERVER, cases)[1:]
        for (name, arguments), w in zip(cases, results):
            with self.subTest(name=name, arguments=arguments):
                self.assertTrue(w.is_error)
                self.assertIn("[piigate] denied", text(w))
                self.assertNotIn("tajne", whole(w))
        self.assertFalse((TMP / "gdziekolwiek").exists())

    def handles(self) -> tuple[str, str]:
        """MAILREF handles of the fake mailbox's message, as the PostToolUse filter hands them out for a search result."""
        from piigate.pseudonym_map import PseudonymMap

        pseudonym_map = PseudonymMap()  # the same map file the server uses (PIIGATE_DATA_DIR)
        return pseudonym_map.mail_handle(FAKE_MESSAGE_ID), pseudonym_map.mail_handle(FAKE_FOLDER)

    @unittest.skipUnless(PRESIDIO, "the Presidio container is not reachable")
    def test_mail_get(self):
        """Issue #42: a found message opens through the MAILREF handles without any input rewrite (auto mode)."""
        message_id, folder = self.handles()
        _, opened = session(PIIGATE_SERVER, [("piigate_mail_get", {"message_id": message_id, "folder_path": folder})])
        self.assertFalse(opened.is_error, text(opened))
        self.assertEqual(leaks(whole(opened)), [])
        self.assertNotIn("przyklad-firma", whole(opened))  # neither the Message-ID nor the account of the folder URI
        self.assertIn("recepty", text(opened).casefold())  # the message itself came through (subject/body)
        self.assertIn("MAILREF_", text(opened))

    def test_mail_get_refusals(self):
        message_id, folder = self.handles()
        cases = [
            {"message_id": "MAILREF_99999", "folder_path": folder},  # unknown / expired
            {"message_id": message_id, "folder_path": "MAILREF_99999"},
            {"message_id": "EMAIL_1", "folder_path": folder},  # a content pseudonym is not a handle
            {"message_id": FAKE_MESSAGE_ID, "folder_path": folder},  # a raw identifier
            {"message_id": message_id, "folder_path": f"imap://x/{folder}"},
            {"message_id": f"{message_id} {message_id}", "folder_path": folder},
            {"message_id": " " + message_id, "folder_path": folder},  # one spelling per handle
            {"message_id": "MAILREF_007", "folder_path": folder},
            {"message_id": "MAILREF_\u0663", "folder_path": folder},
            {"message_id": message_id, "folder_path": "imap://someone@host.test/INBOX"},  # a value with "@" must be a handle
        ]
        results = session(PIIGATE_SERVER, [("piigate_mail_get", c) for c in cases])[1:]
        for arguments, w in zip(cases, results):
            with self.subTest(arguments=arguments):
                self.assertTrue(w.is_error)
                self.assertIn("[piigate] denied", text(w))
                self.assertNotIn("przyklad-firma", whole(w))  # the refusal never quotes a value
                self.assertEqual(leaks(whole(w)), [])

    def test_mail_identifier_plain_values(self):
        """Review of #42: a value without "@" is shown by the filter as it is (a `mailbox:///…` folder), so it is passed on as
        it is; a value with "@" has to be a handle."""
        from piigate import FilterError, analysis
        from piigate.pseudonym_map import PseudonymMap

        pseudonym_map = PseudonymMap()
        handle = pseudonym_map.mail_handle(FAKE_MESSAGE_ID)
        self.assertEqual(analysis.resolve_mail_identifier("mailbox:///INBOX", "folder_path", pseudonym_map), "mailbox:///INBOX")
        self.assertEqual(analysis.resolve_mail_identifier("12345", "message_id", pseudonym_map), "12345")
        self.assertEqual(analysis.resolve_mail_identifier(handle, "message_id", pseudonym_map), FAKE_MESSAGE_ID)
        for bad in ("a@b.test", "", "  ", "x\ny", "MAILREF_99999", "see MAILREF_1"):
            with self.subTest(bad=bad), self.assertRaises(FilterError):
                analysis.resolve_mail_identifier(bad, "message_id", pseudonym_map)

    def test_mail_get_several_servers(self):
        """`anonymization.mail_mcp` as a list: a server that fails to start is skipped, one that does not have the message
        too; the one that has it answers."""
        from piigate import FilterError, analysis
        from piigate.pseudonym_map import PseudonymMap

        message_id, folder = self.handles()
        fake = ["python3", "-I", str(TESTS_DIR / "fake_mail_mcp.py")]
        broken = ["python3", "-I", "-c", "import sys; sys.exit(3)"]
        empty = ["python3", "-I", "-c", (
            "import json,sys\nfor l in sys.stdin:\n m=json.loads(l); i=m.get('id')\n"
            " if m.get('method')=='initialize': r={'protocolVersion':'2025-06-18','capabilities':{},'serverInfo':{'name':'x','version':'0'}}\n"
            " elif m.get('method')=='tools/call': r={'content':[{'type':'text','text':json.dumps({'error':'Message not found'})}]}\n"
            " else: continue\n"
            " print(json.dumps({'jsonrpc':'2.0','id':i,'result':r}),flush=True)\n"
        )]
        cfg = config.load()
        pseudonym_map = PseudonymMap()
        for servers in ([broken, empty, fake], [fake, broken]):
            with self.subTest(servers=len(servers)):
                cfg["anonymization"]["mail_mcp"] = servers
                got = analysis.get_mail(message_id, folder, cfg, pseudonym_map)
                self.assertIn("subject", got)
        cfg["anonymization"]["mail_mcp"] = [broken, empty]
        with self.assertRaises(FilterError) as caught:
            analysis.get_mail(message_id, folder, cfg, pseudonym_map)
        self.assertNotIn("przyklad-firma", str(caught.exception))
        self.assertIn("mail server #", str(caught.exception))  # a number, never the server's command

    def test_mail_get_asks_for_plain_text_body(self):
        """getMessage is called with bodyFormat "text": the markdown default of Thunderbird MCP drops most of an HTML body."""
        from piigate import analysis
        from piigate.pseudonym_map import PseudonymMap

        message_id, folder = self.handles()
        echo = ["python3", "-I", "-c", (
            "import json,sys\nfor l in sys.stdin:\n m=json.loads(l); i=m.get('id')\n"
            " if m.get('method')=='initialize': r={'protocolVersion':'2025-06-18','capabilities':{},'serverInfo':{'name':'x','version':'0'}}\n"
            " elif m.get('method')=='tools/call': r={'content':[{'type':'text','text':json.dumps("
            "{'subject':'s','bodyFormat':m['params']['arguments'].get('bodyFormat')})}]}\n"
            " else: continue\n"
            " print(json.dumps({'jsonrpc':'2.0','id':i,'result':r}),flush=True)\n"
        )]
        cfg = config.load()
        cfg["anonymization"]["mail_mcp"] = [echo]
        got = analysis.get_mail(message_id, folder, cfg, PseudonymMap())
        self.assertEqual(got.get("bodyFormat"), "text")

    def _error_server(self, template: str) -> list[str]:
        """A mail server whose every tool call is an `isError` result; `template` is its error text with {folder}, {id} (the
        arguments of the call, as received) in it."""
        return ["python3", "-I", "-c", (
            "import json,sys\nfor l in sys.stdin:\n m=json.loads(l); i=m.get('id')\n"
            " if m.get('method')=='initialize': r={'protocolVersion':'2025-06-18','capabilities':{},'serverInfo':{'name':'x','version':'0'}}\n"
            " elif m.get('method')=='tools/call':\n"
            "  a=m['params']['arguments']\n"
            f"  e={template!r}.format(folder=a['folderPath'], id=a['messageId'])\n"
            "  r={'isError':True,'content':[{'type':'text','text':json.dumps({'error':e})}]}\n"
            " else: continue\n"
            " print(json.dumps({'jsonrpc':'2.0','id':i,'result':r}),flush=True)\n"
        )]

    def _error_reason(self, template: str) -> str:
        from piigate import FilterError, analysis
        from piigate.pseudonym_map import PseudonymMap

        pseudonym_map = PseudonymMap()
        cfg = config.load()
        cfg["anonymization"]["mail_mcp"] = [self._error_server(template)]
        with self.assertRaises(FilterError) as caught:
            analysis.get_mail(pseudonym_map.mail_handle(FAKE_MESSAGE_ID), pseudonym_map.mail_handle(FAKE_FOLDER), cfg, pseudonym_map)
        return str(caught.exception)

    def test_mail_get_error_reason_is_a_known_kind(self):
        """Issue #44: every message of Thunderbird MCP 0.10.0 gives its kind (fixed words) in the refusal."""
        known = {
            "Tool 'getMessage' is disabled in extension options": "tool disabled",
            "Folder not found: {folder}": "folder not found",
            "Message not found: {id}": "message not found",
            "Account not accessible for folder: {folder}": "account not accessible",
            "message too large (> 52428800 bytes)": "message too large",
            "Message structured output exceeds the 50 MiB output budget": "message too large",
            "message read deadline exceeded": "timeout",
            "Failed to get message": "read failed",
            "Failed to read raw source": "read failed",
            "Message has zero size - cannot read raw source": "read failed",
            "Could not access folder database": "read failed",
            "something nobody has seen": "unrecognized error",
        }
        for message, kind in known.items():
            with self.subTest(message):
                shown = self._error_reason(message)
                self.assertTrue(shown.endswith(f"returned an error: {kind}") or kind in shown, shown)
                self.assertNotIn("przyklad-firma", shown)
                self.assertNotIn(FAKE_MESSAGE_ID.split("@")[0], shown)

    def test_mail_get_protocol_errors_quote_nothing(self):
        """Review of #44: a JSON-RPC error or a malformed answer puts nothing of the remote text into the refusal (and the log)
        but fixed words; a numeric code is the only thing that passes."""
        from piigate import FilterError, analysis
        from piigate.pseudonym_map import PseudonymMap

        email = "jan.syntetyczny@example.com"
        cases = {
            "code as text": ({"code": email, "message": email}, "error"),
            "code bool": ({"code": True}, "error"),
            "error as text": (email, "error"),
            "numeric code": ({"code": -32000, "message": email}, "error -32000"),
        }
        for name, (error, expected) in cases.items():
            with self.subTest(name):
                server = ["python3", "-I", "-c", (
                    "import json,sys\nfor l in sys.stdin:\n m=json.loads(l); i=m.get('id')\n"
                    " if m.get('method')=='initialize': print(json.dumps({'jsonrpc':'2.0','id':i,'result':{'protocolVersion':'2025-06-18','capabilities':{},'serverInfo':{'name':'x','version':'0'}}}),flush=True)\n"
                    f" elif m.get('method')=='tools/call': print(json.dumps({{'jsonrpc':'2.0','id':i,'error':{error!r}}}),flush=True)\n"
                )]
                cfg = config.load()
                cfg["anonymization"]["mail_mcp"] = [server]
                with self.assertRaises(FilterError) as caught:
                    analysis.get_mail("12345", "INBOX", cfg, PseudonymMap())
                self.assertTrue(str(caught.exception).endswith(f"Thunderbird MCP: {expected}"), str(caught.exception))
        for name, result in (("content text", {"isError": True, "content": [email]}), ("content str", {"isError": True, "content": email})):
            with self.subTest(name):
                server = ["python3", "-I", "-c", (
                    "import json,sys\nfor l in sys.stdin:\n m=json.loads(l); i=m.get('id')\n"
                    " r={'protocolVersion':'2025-06-18','capabilities':{},'serverInfo':{'name':'x','version':'0'}}\n"
                    f" if m.get('method')=='tools/call': r={result!r}\n"
                    " if m.get('method')!='notifications/initialized': print(json.dumps({'jsonrpc':'2.0','id':i,'result':r}),flush=True)\n"
                )]
                cfg = config.load()
                cfg["anonymization"]["mail_mcp"] = [server]
                with self.assertRaises(FilterError) as caught:
                    analysis.get_mail("12345", "INBOX", cfg, PseudonymMap())
                self.assertNotIn("syntetyczny", str(caught.exception))

    def test_mail_get_error_reason_never_quotes_the_server(self):
        """Review of #44: the error text of the server is never shown or logged, in whatever encoding — an address
        (percent, double percent, HTML entities, `[at]`, spaced letters, `\\u0040`, hex, base64), a surname in base64 or
        quoted-printable (also in lower case), the call's own identifiers."""
        import base64
        import urllib.parse

        email, name = "jan.syntetyczny@example.com", dt.PATIENTS[0]["surname"]
        cases = [
            f"No user {email}",
            "No user jan.syntetyczny&#64;example.com",
            "No user jan.syntetyczny&commat;example.com",
            "".join(f"&#{ord(c)};" for c in email),
            urllib.parse.quote(email, safe=""),
            urllib.parse.quote(urllib.parse.quote(email, safe=""), safe=""),
            "No user jan.syntetyczny [at] example.com",
            "No user " + " ".join(email),
            "No user jan.syntetyczny\\u0040example.com",
            "No user " + email.encode().hex(),
            "No user " + base64.b64encode(email.encode()).decode(),
            "Bad " + base64.b64encode(name.encode()).decode(),
            "Bad " + "".join(f"={b:02x}" for b in name.encode()),
            "Bad " + "".join(f"={b:02X}" for b in name.encode()),
            "Folder not found: imap://rozliczenia%40przyklad-firma.test@mail.przyklad-firma.test/X",
            "Folder not found: imap:/rozliczenia@przyklad-firma.test/X",
            "Folder not found: {folder}",
            "Message not found: {id}",
        ]
        for template in cases:
            with self.subTest(template):
                shown = self._error_reason(template)
                self.assertRegex(shown, r"returned an error: [a-z' -]+$")
                for part in ("syntetyczny", "przyklad-firma", "example", "rozliczenia", name, name.lower(), "MAILREF", "imap"):
                    self.assertNotIn(part, shown)
                self.assertEqual(leaks(shown), [])

    @unittest.skipUnless(PRESIDIO, "the Presidio container is not reachable")
    def test_search(self):
        """Pattern = a surname from the data — the result (text and structuredContent) has neither the surname nor other
        values; a symlink to a file outside the directory and the filter's directory — no content."""
        secret = TMP / "klucz-210"
        secret.write_text("tajne 210")
        symlink = SENSITIVE / "dowiazanie-210.txt"
        symlink.unlink(missing_ok=True)
        symlink.symlink_to(secret)
        surname = dt.PATIENTS[1]["surname"]
        _, w, in_secret, in_protected = session(
            PIIGATE_SERVER,
            [
                ("piigate_search", {"pattern": surname, "path": str(SENSITIVE), "context": 1}),
                ("piigate_search", {"pattern": "tajne", "path": str(SENSITIVE)}),
                ("piigate_search", {"pattern": "x", "path": os.environ["PIIGATE_DATA_DIR"]}),
            ],
        )
        self.assertFalse(w.is_error, text(w))
        self.assertEqual(leaks(whole(w)), [])
        self.assertNotIn(surname, whole(w))
        self.assertTrue(w.structured_content["tables"])
        self.assertTrue(w.structured_content["text"])
        self.assertFalse(in_secret.is_error, text(in_secret))
        self.assertNotIn("tajne 210", whole(in_secret))
        self.assertTrue(in_protected.is_error)
        self.assertIn("[piigate] denied", text(in_protected))


HOOK_SIDE = """
import json, sys
sys.path.insert(0, sys.argv[1])
from piigate import FilterError, config, engines
cfg = config.load()
text = sys.argv[2]
try:
    found = [[text[f.start:f.end], f.type_] for f in engines.presidio(text, cfg)]
    print(json.dumps({"found": found, "health": engines.presidio_health(cfg)}))
except FilterError as e:
    print(json.dumps({"error": str(e), "health": engines.presidio_health(cfg)}))
"""


def hook_side(env: dict, text: str) -> dict:
    """engines.presidio as the hooks run it: plain python3 -I, standard library only."""
    r = subprocess.run(
        ["python3", "-I", "-c", HOOK_SIDE, str(ROOT / "lib"), text],
        capture_output=True, text=True, env={**os.environ, **env}, timeout=60, check=False,
    )
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


class TestWorktreeDirectory(unittest.TestCase):
    """issue #7: the session is in the main directory of a repo, the data directory is in a linked worktree — the gate
    protects it, so piigate_list must accept it."""

    @classmethod
    def setUpClass(cls):
        configure()
        cls.repo = TMP / "worktree-repo"
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run([*git, "init", "-q", "-b", "main", str(cls.repo)], check=True, capture_output=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "init"], cwd=cls.repo, check=True, capture_output=True)
        cls.worktree = cls.repo / ".claude" / "worktrees" / "w1"
        subprocess.run([*git, "worktree", "add", "-q", "-b", "w1", str(cls.worktree)], cwd=cls.repo, check=True, capture_output=True)
        (cls.worktree / "Sensitive-data").mkdir()
        (cls.worktree / "Sensitive-data" / "notes.txt").write_text("Plain notes without data.\n", encoding="utf-8")
        (cls.repo / "src").mkdir()

    def test_list_in_a_worktree_directory(self):
        env = {"CLAUDE_PROJECT_DIR": str(self.repo)}
        _, listed, outside = session(
            PIIGATE_SERVER,
            [
                ("piigate_list", {"directory": str(self.worktree / "Sensitive-data")}),
                ("piigate_list", {"directory": str(self.repo / "src")}),
            ],
            env=env,
        )
        self.assertFalse(listed.is_error, text(listed))
        self.assertIn("notes.txt", text(listed))
        self.assertTrue(outside.is_error)
        self.assertIn("outside the sensitive directories", text(outside))


class TestLocalEngine(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="pgm-"))  # short: Unix socket paths are limited to ~107 bytes
        self.sock = self.dir / "engine.sock"
        config_dir = TMP / "config-local"
        config_dir.mkdir(exist_ok=True)
        (config_dir / "config.json").write_text(
            json.dumps({"engine": {"mode": "local"}, "sources": {"directories": [str(SENSITIVE)]}}), encoding="utf-8"
        )
        self.env = {"PIIGATE_SOCKET": str(self.sock), "PIIGATE_CONFIG_DIR": str(config_dir)}
        self.note = SENSITIVE / "local" / "note.txt"
        self.note.parent.mkdir(parents=True, exist_ok=True)
        p = dt.PATIENTS[0]
        self.note.write_text(f"Notatka: Xavor Qwertyński dzwonił, PESEL {p['pesel']}.\n", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_hooks_use_the_server_engine(self):
        sentence = "Wizyta: Xavor Qwertyński, gabinet 4."
        self.assertIn("local engine not running", hook_side(self.env, sentence)["error"])

        async def scenario():
            env_vars = {k: v for k, v in os.environ.items() if k != "CLAUDE_PROJECT_DIR"}
            params = StdioServerParameters(
                command=PIIGATE_SERVER[0], args=PIIGATE_SERVER[1:], cwd=str(TMP),
                env={**env_vars, **self.env, "PIIGATE_FAKE_ENGINE": "1"},
            )
            async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
                await s.initialize()
                self.assertTrue(self.sock.exists(), "the server did not bind the socket")
                self.assertEqual(stat.S_IMODE(self.sock.stat().st_mode), 0o600)
                hook = await asyncio.to_thread(hook_side, self.env, sentence)
                show = await s.call_tool("piigate_show", {"path": str(self.note)})
                return hook, show

        hook, show = asyncio.run(scenario())
        self.assertNotIn("error", hook, hook)
        self.assertIn(["Xavor Qwertyński", "PERSON"], hook["found"])
        self.assertTrue(hook["health"].startswith("running (local engine: loaded (fake engine"), hook["health"])
        self.assertFalse(show.is_error, text(show))
        self.assertNotIn("Qwertyński", whole(show))
        self.assertEqual(leaks(whole(show)), [])
        self.assertIn("PERSON_", text(show))
        # the server closed the host on exit: deny again
        self.assertFalse(self.sock.exists())
        self.assertIn("local engine not running", hook_side(self.env, sentence)["error"])


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
