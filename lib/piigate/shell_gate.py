"""AstGate: the Bash gate with a front-end built on the shfmt syntax tree (SHADOW — issue 340, not used by any hook).

`AstGate(Gate)` replaces only what turns the command line into facts: the flat token list, the stages, the directories
each stage runs in, the substitutions, the heredoc bodies, the places that run a named program. All of it comes from
one `shell.parse` per command. The classification stays the one of `Gate` (option tables GIT_SPECS / FILTER_SPECS,
`_scan`, `_allowed`, `_stage_class`, `_stage_kinds`, `_operand_locations`, the directory-name markers, the verdicts).

NOTHING under lib/piigate or hooks imports this module (tests/test_shell_gate.py checks it). A command the parser cannot
read is DENIED here; `parse_error` then holds the message so that a measurement can count it as its own category.

The flat token list: every simple command of the tree (also those in `$( )`, `<( )`, `-c` scripts, shell heredocs) is one
stage; stages are joined by `|` (the command receives a pipe), `&` (after a background command) or `;`; redirections are
`[fd] op target` after the arguments; an assignment is `NAME=value` before them. A word that is one quoted fragment is
a `QuotedToken`. Nested commands follow the command that contains them, after the whole pipeline.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import gate, shell, verdict
from .gate import DIRECT_LAUNCHERS, LAUNCHERS, SHELLS, QuotedToken, Reason

OPERATOR_WORD = re.compile(r"[;&|()<>\n]+|\d*[<>]+[&|]?\d*-?")  # a WORD that the flat list would show as an operator
# commands whose arguments are only text or names for the shell itself — a relative path there reads nothing
TEXT_ONLY = {
    "echo", "printf", "true", "false", ":", "test", "[", "[[", "((", "let", "export", "declare", "typeset", "local", "readonly",
    "unset", "set", "shift", "wait", "sleep", "pwd", "for", "select", "case", "exit", "return", "read", "cd", "pushd", "popd",
}
SUBSTITUTION_ORIGINS = ("$(", "`", "<(", ">(")
# programs that read the files they are given as operands (a path built by a command substitution is an unknown path, #22) and
# the options whose NEXT word is a value, not a file
READERS = {
    "cat", "tac", "head", "tail", "less", "more", "most", "nl", "wc", "sort", "uniq", "cut", "paste", "join", "comm", "diff",
    "cmp", "grep", "egrep", "fgrep", "zgrep", "rg", "rga", "ag", "ack", "sed", "awk", "gawk", "mawk", "jq", "yq", "gojq", "xxd",
    "od", "hexdump", "strings", "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum", "b2sum", "cksum", "bat", "batcat",
    "column", "fold", "rev", "expand", "unexpand", "shuf", "pr", "fmt", "split", "csplit", "cp", "mv", "rsync", "scp", "install",
    "tar", "zip", "unzip", "7z", "find", "fd", "fdfind", "source", ".",
}
PROGRAM_FIRST = {"grep", "egrep", "fgrep", "zgrep", "rg", "rga", "ag", "ack", "sed", "awk", "gawk", "mawk", "jq", "yq", "gojq"}
VALUE_OPTIONS = {
    "head": {"-n", "-c"}, "tail": {"-n", "-c", "-s"}, "cut": {"-d", "-f", "-c", "-b"}, "sort": {"-k", "-t", "-S", "-T", "-o"},
    "join": {"-t", "-j", "-1", "-2", "-o"}, "paste": {"-d"}, "fold": {"-w"}, "nl": {"-b", "-n", "-w", "-s", "-v", "-i"},
    "awk": {"-F", "-v"}, "gawk": {"-F", "-v"}, "mawk": {"-F", "-v"}, "split": {"-l", "-b", "-n", "-a"}, "wc": set(),
    "grep": {"-e", "-m", "-A", "-B", "-C"}, "egrep": {"-e", "-m", "-A", "-B", "-C"}, "fgrep": {"-e", "-m", "-A", "-B", "-C"},
    "rg": {"-e", "-m", "-A", "-B", "-C", "-g", "-t", "-T", "-j", "--glob", "--type", "--type-not", "--max-count"},
    "sed": {"-e"}, "jq": {"--arg", "--argjson", "--slurpfile", "--rawfile"},
}
XARGS_VALUE_OPTIONS = {"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "--max-args", "--max-procs", "--delimiter", "--arg-file"}
# the only commands a compound list may use to touch a sensitive source without reading it (they create, remove or change modes)
CREATE_COMMANDS = {"mkdir", "rm", "rmdir", "touch", "chmod", "chown", "chgrp"}
# ... and the options they may have there (#32): (short flags, short options with a value, long flags, long options with a value).
# Anything else — `-v`, `-c`, `--changes`, `-i`, `-I`, `--reference`, an abbreviated long option — can print the names it touches
# (names in a sensitive directory can be personal data) or read another file, so it makes the stage a read.
_OWNER_FLAGS = ("Rfh", "", ("--recursive", "--quiet", "--silent", "--no-dereference"), ())
CREATE_FLAGS = {
    "mkdir": ("p", "m", ("--parents",), ("--mode",)),
    "rm": ("rRfd", "", ("--recursive", "--force", "--dir"), ()),
    "rmdir": ("p", "", ("--parents", "--ignore-fail-on-non-empty"), ()),
    "touch": ("amch", "dt", ("--no-create", "--no-dereference"), ("--date",)),
    "chmod": _OWNER_FLAGS,
    "chown": _OWNER_FLAGS,
    "chgrp": _OWNER_FLAGS,
}
# programs known to treat what they read from stdin (or from `<(…)`) as DATA, never as code — the only receivers of text that a
# stage builds with an expansion (#41); everything else is a possible interpreter. A program that takes a program or a command in
# an option has an explicit list of the options it may have there (FILTER_OPTIONS): every other option, an abbreviated long
# option included (getopt_long takes `--co` for `--compress-program`), and every word that is not literal and not the value of
# an option makes it no filter. A program of the list without an entry here has no option that runs anything (grep, cat, wc…).
STDIN_DATA = shell.DATA_ONLY | {
    "sort", "tee", "less", "more", "tac", "pr", "fmt", "expand", "unexpand", "diff", "cmp", "comm", "jq", "gojq", "sed",
    "awk", "gawk", "mawk", "piigate", "pbcopy", "wl-copy", "xclip", "xsel", "rg", "sha224sum", "sha384sum",
}
CHECKSUM_PROGRAMS = {"md5sum", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "b2sum", "cksum"}
# name -> (short flags, short options with a value, long flags, long options with the number of words they take)
_JQ_OPTIONS = ("rcsnCMSaejR", "", frozenset({
    "--raw-output", "--compact-output", "--slurp", "--null-input", "--color-output", "--monochrome-output", "--sort-keys",
    "--ascii-output", "--exit-status", "--join-output", "--raw-input", "--tab", "--seq", "--stream", "--raw-output0",
}), {"--arg": 2, "--argjson": 2, "--indent": 1})
FILTER_OPTIONS = {
    "sed": ("nErsuz", "e", frozenset({"--quiet", "--silent", "--regexp-extended", "--separate", "--unbuffered", "--null-data"}),
            {"--expression": 1}),
    "sort": ("bdfghiMnrRuVzcCms", "ktS", frozenset({
        "--ignore-leading-blanks", "--dictionary-order", "--ignore-case", "--general-numeric-sort", "--human-numeric-sort",
        "--ignore-nonprinting", "--month-sort", "--numeric-sort", "--random-sort", "--reverse", "--stable", "--unique",
        "--version-sort", "--zero-terminated", "--check", "--merge",
    }), {"--key": 1, "--field-separator": 1, "--buffer-size": 1}),
    "jq": _JQ_OPTIONS,
    "gojq": _JQ_OPTIONS,
    "awk": ("", "Fv", frozenset(), {}),
    "gawk": ("", "Fv", frozenset(), {}),
    "mawk": ("", "Fv", frozenset(), {}),
    # ripgrep: only options that select and print, and `--no-config` is REQUIRED (see `_stdin_refusal`): ripgrep takes more options,
    # `--pre` among them, from the file named by RIPGREP_CONFIG_PATH, and that file may have been written by an earlier call. Not
    # `--pre` / `--pre-glob` / `--hostname-bin` (run a program), `-z` (a decompressor), `-f` / `--file` (a file of patterns)
    "rg": ("iSsnNvwxcoFIHhlLqUauPbp0", "emABCgtTrMdE", frozenset({
        "--ignore-case", "--smart-case", "--case-sensitive", "--line-number", "--no-line-number", "--invert-match", "--word-regexp",
        "--line-regexp", "--count", "--only-matching", "--fixed-strings", "--no-filename", "--with-filename", "--files-with-matches",
        "--files-without-match", "--quiet", "--no-heading", "--heading", "--text", "--multiline", "--pcre2", "--no-messages", "--null",
        "--column", "--trim", "--no-config", "--no-ignore", "--hidden",
    }), {
        "--regexp": 1, "--max-count": 1, "--after-context": 1, "--before-context": 1, "--context": 1, "--glob": 1, "--type": 1,
        "--type-not": 1, "--replace": 1, "--max-columns": 1, "--color": 1, "--max-depth": 1,
    }),
    "less": ("NSRrFXiIqQsnwJ", "", frozenset(), {}),
    "more": ("", "", frozenset(), {}),
}
# where a program of STDIN_DATA may live when it is named by a path (`/usr/bin/sort`); any other path (`./cat`, `/tmp/x/sort`) is
# a file the model may have written, not the filter (#43)
SYSTEM_BINDIRS = ("/usr/bin", "/bin", "/usr/local/bin")
# `< file` read by one of these is not text the line builds, even when the NAME of the file is built (#43): an interpreter or a shell run
# on a script FILE of its own that exists (`python3 script.py < "$f"`) and a local client of a database that has only the options of
# DB_OPTIONS. A client that gets the same text from a heredoc or a here-string with an expansion stays refused: `psql` and `mysql` run
# what they read (`\!` is a shell command), so only the text of a file that nobody built is data. Review: no `deno` / `bun` (a
# subcommand is no script), nothing in a container (`docker exec … psql`: which program reads it cannot be told from the words), no
# `sqlite3` (a dot-command in an argument runs a shell). The file name is still judged as the path it is (#22).
FILE_INTERPRETERS = {"python", "python3", "node", "nodejs", "perl", "ruby", "php", "lua"}
# client -> (flags, options with a value, long options with a value): any other option may run a file or a command (`psql -f`/`-c`,
# `mysql -e`/`--init-command`/`--defaults-file`)
DB_OPTIONS = {
    "psql": (frozenset({"-q", "-A", "-t", "-X", "-w", "-W", "-1", "--quiet", "--no-psqlrc"}), frozenset({"-h", "-p", "-U", "-d"}),
             frozenset({"--host", "--port", "--username", "--dbname"})),
    "mysql": (frozenset({"-s", "-B", "-N", "-q", "-p", "--batch", "--silent", "--skip-column-names", "--no-defaults"}),
              frozenset({"-h", "-P", "-u", "-D"}), frozenset({"--host", "--port", "--user", "--database"})),
}
DB_OPTIONS["mariadb"] = DB_OPTIONS["mysql"]
# a file read by a database client that LOADS it (`pg_restore -d db < dump`, `psql -d db < dump.sql`, also through
# `docker compose exec -T svc …` / `docker exec -i c …` and `sh -c '<client …>'`): what the client prints is its own status and the
# results of the statements, which go through the output filter — the file's text is not the output (#51). The path of the file is
# judged as any path (sensitive directories, symlinks). The check of its CONTENT is waived only where it has no verdict (too large,
# binary, unknown — `_db_waived`); a verdict with personal data is a denial as before. And even then the line is not let through
# silently: it is denied as `db-load` (not a hard label), a question for the user (consent), because the options below cannot make
# the load safe by themselves. A client qualifies only when:
#  - its options are KNOWN not to print or write its input (no echo, no verbose, no `-f` / `-l` / `-e` / `-c`, no output file);
#  - it goes to the LOCAL server: no `-h` / `--host` or a literal localhost / 127.0.0.1 / ::1 / a socket path (`/…`), `--socket` a path,
#    no connection string as `-d` / operand (`host=evil`, `postgres://…`), no `PG*` / `MYSQL_*` / `MARIADB_*` assignment on the line,
#    no `docker exec -e`, no `--defaults-file` / `--login-path`. LIMIT: the environment of the process itself (`PGHOST` set in the
#    session, `~/.pgpass`, `~/.my.cnf`, a service file) is unknown to the gate;
#  - it does not go on after an error, which would repeat the text of the file in its messages (`LINE 3: …`, `near '…'`):
#    `psql -v ON_ERROR_STOP=1`, `sqlite3 -bail`, `pg_restore --exit-on-error`; `mysql` stops by itself (so no `-f` / `--force`);
#  - for `pg_restore` a target database (without one it writes the SQL of the archive to stdout).
#  - the client's options take literal values, or a plain `$VAR` (`-U "$POSTGRES_USER"`: the environment of the container), never `$(…)`;
#  - the file is named once on the line (the basename occurs once in its text) and nothing else reads it; the client's output goes
#    nowhere (no pipe, no redirect).
# NOT guaranteed: `-h 127.0.0.1 -p <port>` may be a tunnel to another server, and `-S <path>` a socket of an unknown server. A verdict
# CLEAN (checked, no personal data) says nothing about meta commands IN the file (`\copy … TO STDOUT`, `\!`, `.read`, `.shell`, a SELECT)
# — the old gate allows such a file as well, so nothing changes for it; and for the file that was not checked the first error of a
# client that stops prints the statement that failed.
# the labels no consent can lift (`db-load` and the others are questions or ordinary denials)
HARD_LABELS = frozenset({"filter-files", "mcp-piigate", "human-only", "piigate-subcommand", "marker-dir", "human-only-precise"})


def DB_VAR_VALUE(w) -> bool:
    """The value of a client option that is not literal: a plain `$VAR` / `"$VAR"` / `${VAR}` — the environment of the container
    (`-U "$POSTGRES_USER"`) — never a substitution, an arithmetic or a pattern."""
    return len(w.segs) == 1 and w.segs[0][0] == "var" and not ({"cmd", "proc", "arith", "glob"} & w.kinds)


LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DB_ENVIRONMENT = re.compile(r"(?:PG|MYSQL|MARIADB|LIBPQ)[A-Z0-9_]*")
DB_LOAD = {
    "pg_restore": {
        "short": frozenset("ceO1xsavw") | {"C"}, "vshort": frozenset("UdhpnNtF"),
        "long": frozenset({"--clean", "--create", "--if-exists", "--exit-on-error", "--single-transaction", "--no-owner", "--no-privileges", "--no-acl",
                           "--no-comments", "--no-publications", "--no-subscriptions", "--no-security-labels", "--no-tablespaces",
                           "--no-table-access-method", "--no-data-for-failed-tables", "--disable-triggers", "--data-only", "--schema-only",
                           "--verbose", "--no-password"}),
        "vlong": frozenset({"--username", "--dbname", "--host", "--port", "--schema", "--exclude-schema", "--table", "--format"}),
        "need": frozenset({"-d", "--dbname"}), "operands": 0, "checked": {}, "conninfo": True,
        "must": frozenset({"-e", "--exit-on-error"}),
    },
    "psql": {
        "short": frozenset("qAtXw1"), "vshort": frozenset("hpUdv"),
        "long": frozenset({"--quiet", "--no-psqlrc", "--single-transaction", "--no-password", "--no-align", "--tuples-only"}),
        "vlong": frozenset({"--host", "--port", "--username", "--dbname", "--set", "--variable"}),
        "need": frozenset(), "operands": 2,
        "checked": {"-v": r"ON_ERROR_STOP=(?:1|on|true)", "--set": r"ON_ERROR_STOP=(?:1|on|true)", "--variable": r"ON_ERROR_STOP=(?:1|on|true)"},
        "conninfo": True, "must": frozenset({"ON_ERROR_STOP"}),
    },
    "mysql": {
        "short": frozenset("sBNqCo"), "vshort": frozenset("hPuDS"),
        "long": frozenset({"--batch", "--silent", "--skip-column-names", "--no-defaults", "--binary-mode", "--compress"}),
        "vlong": frozenset({"--host", "--port", "--user", "--database", "--default-character-set", "--socket"}),
        "need": frozenset(), "operands": 1, "checked": {}, "password": True,
    },
    "sqlite3": {
        "short": frozenset(), "vshort": frozenset(), "long": frozenset(), "vlong": frozenset(), "need": frozenset(), "operands": 1, "checked": {},
        "singles": frozenset({"-bail", "-batch", "-noheader", "-header"}), "min_operands": 1, "must": frozenset({"-bail"}),
    },
}
DB_LOAD["mariadb"] = DB_LOAD["mysql"]
CONTAINER_FLAGS = frozenset({"-T", "-i", "-t", "-it", "-ti", "-iT", "-Ti", "--no-TTY", "--interactive", "--tty"})
CONTAINER_VALUES = frozenset({"-u", "--user", "-w", "--workdir"})
COMPOSE_VALUES = frozenset({"-f", "--file", "-p", "--project-name", "--project-directory", "--profile"})
# `docker exec` options that change nothing but the terminal / user / directory of a program inside the container
REMOTE_DOCKER_FLAGS = {"-i", "-T", "-t", "-it", "-ti", "-iT", "-Ti", "--interactive", "--no-TTY", "--tty"}
REMOTE_DOCKER_VALUES = {"-u", "--user", "-w", "--workdir"}
PYTHON_PLAIN_FLAGS = {"-u", "-B", "-O", "-OO", "-q", "-I", "-s", "-S", "-E"}  # python options that do not run or load code
# a prefix assignment that is harmless to a program that reads its input as data (`LC_ALL=C sort`); any other (`LESSOPEN=… less`,
# `PATH=. sort`, `GIT_EDITOR=sh git commit -e`, `LD_PRELOAD=… cat`) lets the environment decide what the program runs: no exception
# of the data receivers and the data filters holds for such a call (#43)
HARMLESS_ASSIGNMENTS = {"LC_ALL", "LANG", "TZ"}
# names that, assigned or exported ANYWHERE in the line, change what a data receiver (git, gh, kubectl, openssl) starts
RECEIVER_ENVIRONMENT = re.compile(
    r"(?:GIT|GH|KUBE|OPENSSL|LD|MYSQL|NODE)_\w*|PG\w*|PYTHON\w*|PERL5\w*|RUBY\w*|LESS\w*|AWK\w*|RIPGREP\w*|BAT\w*|HOME|XDG_CONFIG_HOME|PSQLRC|"
    r"EDITOR|VISUAL|PAGER|BROWSER|PATH|BASH_ENV|ENV|KUBECONFIG"
)
NESTED_UNKNOWN = SUBSTITUTION_ORIGINS + ("-c", "eval")  # a call there has arguments the old gate reports as None


@dataclass
class _Body:
    text: str
    quoted: bool
    script: bool  # read by a shell / launcher: code
    stripped: bool  # written to a file / a commit message: dropped from the text view


@dataclass
class _Parsed:
    raw: str
    calls: list[shell.Call]
    tokens: list[str]
    stage_calls: list[shell.Call | None]  # one per stage group of `tokens`
    bodies: list[_Body] = field(default_factory=list)
    view: str = ""
    composed: str = ""  # the line as its WORDS compose it (quotes and variables resolved): `piigate rev''erse` -> `piigate reverse`
    dynamic_body: str = ""  # why an unquoted heredoc given to an interpreter holds a value nobody can read
    rest: frozenset = frozenset()  # the words of the command itself (without the text bodies of its heredocs)
    functions: frozenset = frozenset()  # the names of the functions the line declares
    cd_overflow: bool = False  # a `cd PATTERN` of the line named too many directories to follow (the old gate refuses such a line)


class _TooMany(str):
    """A word with more possible values than are judged one by one: the stage is refused, never judged as the text."""


class _Set(QuotedToken):
    """A word that is one of several known values (the variable of a `for` over static words): `alts` are the others. It is
    a QuotedToken only in the sense of being a plain word (the gate globs it itself)."""

    quoted = False
    alts: tuple = ()

    def __new__(cls, value: str, quote: str = ""):
        return super().__new__(cls, value, quote)


class AstGate(gate.Gate):
    dialect = "bash"

    @staticmethod
    def dialects_for_shell(path: str | None = None) -> list[str]:
        """The grammar(s) to judge a line in: by `$SHELL` — zsh is zsh; bash, sh, dash, ash are bash; any other shell (or
        none) is unknown, and the line is then judged in BOTH grammars: it is refused if either refuses."""
        name = os.path.basename(path if path is not None else os.environ.get("SHELL", ""))
        if name == "zsh":
            return ["zsh"]
        if name in ("bash", "sh", "dash", "ash"):
            return ["bash"]
        return ["bash", "zsh"]

    def __init__(self, cfg: dict, cwd: str, dialect: str | None = None):
        super().__init__(cfg, cwd)
        self._dialects = [dialect] if dialect else self.dialects_for_shell()
        self.dialect = self._dialects[0]
        self.parse_error = ""
        self.parse_kind = ""  # a fixed label of the parse error (`shell.PARSE_KINDS`), for the shadow's count
        self.internal_error = ""
        self._code_label = "stdin-receiver"  # the rule of the last `_expanded_into_code` (a fixed label, see `_stdin_refusal`)
        self._cache: dict[str, _Parsed] = {}
        self._index: dict[int, int] = {}
        self._model: shell.VarModel | None = None
        self._named_dirs: dict[str, str] = {}
        self._current: _Parsed | None = None
        self._db_waived = False  # a loaded file had no content verdict and the check was waived: the line is denied as `db-load`
        self._db_loads: set[str] = set()  # real paths of the files a database client of the line loads (`db-load`, see `_db_load_files`)
        self._stage_log: list[tuple[list[str], set[int], list, bool]] = []  # per stage judged by the last `_touches` (see `_creates_only`)

    # ------------------------------------------------------------------------------------------------ building

    # -- words: the value is computed from the PIECES the tree gives (`shell.subst_word`), never by reading the text
    def _pwd(self, c: shell.Call | None) -> list[str] | None:
        """`$PWD` / `~+` at this command: every directory it may run in (a `cd` that may have failed leaves two), else None.
        Each of them is a possible value, and each is judged — so a symlink reached through `cd ln` is judged as the
        directory it really is (the gate resolves real paths)."""
        if c is None:
            return [self.cwd]
        return sorted(c.cwds) if c.cwd_known else None

    def _word_tokens(self, w: shell.Word, c: shell.Call | None, use: int, origin: str) -> list[str]:
        """The words of the flat list for one word of the tree. Only what is CERTAIN is replaced (a variable with one static
        assignment, a `for` over static words, a function argument, $PWD, $HOME, $TMPDIR, $SHELL, `~+`, a `hash -d` name);
        whatever is not certain stays exactly as written, `$x` and `${x:-…}` and `$(…)` with all their text."""
        if OPERATOR_WORD.fullmatch(w.text):
            # `cat '>' f`, `find -exec x {} \;`: a word that reads like an operator must not become one in the flat list
            # (the classification compares strings: `>` would make `f` a write target)
            return [QuotedToken("\\" + w.text, w.quote or "'")]
        pwd = self._pwd(c)
        model = self._model
        positional = c.positional if c is not None else None

        def lookup(name: str):
            return model.value(name, use, origin, positional, pwd) if model is not None else ("unknown", None)

        variants, unresolved, noglob = shell.subst_word(w, lookup, self.dialect)
        text0 = variants[0][0] if len(variants) == 1 and len(variants[0]) == 1 else None
        if text0 is not None and text0.startswith("/proc/") and "tilde" not in w.kinds:
            # `/proc/self/cwd/..`, `/proc/$$/cwd/..`, `/proc/self/root/…`: the directory of the shell itself, said in another way
            m = re.match(r"/proc/(?:self|thread-self|\$\$|\$\{\$\})/(cwd|root)(?:/(.*))?$", text0)
            if m and (m.group(1) == "root" or pwd is not None):
                bases = pwd if m.group(1) == "cwd" else [""]
                variants = [[(b + "/" + (m.group(2) or "")) if m.group(2) is not None else (b or "/")] for b in bases]
                text0 = variants[0][0] if len(variants) == 1 else None
        if text0 is not None and "tilde" in w.kinds:
            if w.text.startswith("~+") and pwd is not None:  # `~+/x` is $PWD/x, for each directory it may be
                variants = [[b + text0[2:]] for b in pwd]
                text0 = None
            else:
                m = re.match(r"~([A-Za-z_]\w*)", text0)
                if m and m.group(1) in self._named_dirs:  # zsh `hash -d name=path`, then `~name/x`
                    variants = [[self._named_dirs[m.group(1)] + text0[m.end() :]]]
        words = variants[0] if len(variants) == 1 or all(len(v) == 1 for v in variants) else [w.text]
        if {"cmd", "proc"} & w.kinds and w.quoting == "none" and len(words) == 1:
            # an unquoted `$(echo cat P)` / `` `echo cat P` `` / `<(…)`: the shell runs it, and the old tokenizer cut its text
            # at the blanks and at `$ ( )`, so each piece was judged as a word of its own (a path `P` among them) — exactly
            # as here: the text of a substitution is judged the way the old gate judges it
            words = [str(t) for t in gate.Gate._tokens(words[0]) or words[0].split()]
        out: list[str] = []
        for text in words:
            tok = QuotedToken(text, w.quote) if w.quote else (QuotedToken(text, '"') if noglob and len(words) == 1 else text)
            if "(too many)" in unresolved:
                tok = _TooMany(text)
            if len(variants) > 1 and len(words) == 1 and all(len(v) == 1 for v in variants):
                tok = _Set(text, w.quote)
                tok.alts = tuple(v[0] for v in variants[1:])  # a SET: the first is the token, every value is judged
            out.append(tok)
        return out

    def _call_tokens(self, c: shell.Call) -> list[str]:
        use = self._index.get(id(c), 0)
        toks: list[str] = []
        for a in c.assigns:
            value = a.value.text if a.value else ("(" + " ".join(x.text for x in a.array) + ")" if a.array else "")
            toks.append(a.name + ("+=" if a.append else "=") + value)
        for w in c.argv:
            if "zsh" in w.kinds and w.text.startswith("(") and w.text.endswith(")") and w.quoting == "none":
                toks += w.text[1:-1].split()  # zsh `foreach f (a b c)`: a parenthesised word list — each one is a word
            else:
                toks += self._word_tokens(w, c, use, c.origin)
        for r in c.redirects:
            if r.fd:
                toks.append(r.fd)
            if r.heredoc is not None:
                toks += ["<<", r.heredoc.delimiter]
            else:
                toks.append(r.op)
                if r.target is not None:
                    toks += self._word_tokens(r.target, c, use, c.origin)
        return toks

    @staticmethod
    def _descend(c: shell.Call):
        for s in c.substitutions:
            yield s
            yield from AstGate._descend(s)

    def _script_heredoc(self, c: shell.Call) -> bool:
        if not c.argv:
            return True
        words = shell._effective(c.argv)  # `sudo -u x bash <<EOF`
        first = c.argv[0]
        names = {os.path.basename(w.text) for w in (first, *words[:1]) if w.static}
        return bool(names & LAUNCHERS) or bool(c.stdin_interpreter and c.stdin_interpreter in SHELLS)

    def _said(self, w: shell.Word, c: shell.Call) -> str:
        """The word as the shell will use it, as one string (a variable of known value replaced, anything else as written)."""
        return " ".join(str(t) for t in self._word_tokens(w, c, self._index.get(id(c), 0), c.origin))

    @staticmethod
    def _printed_text(c: shell.Call) -> str | None:
        """What `echo` / `printf` print, when their arguments are words of the line (no command inside)."""
        if not all(w.static or {"param"} >= w.kinds - {k for k in w.kinds if k.startswith("$")} for w in c.argv):
            return None
        args = [w.text for w in c.argv[1:] if not (w.text.startswith("-") and re.fullmatch(r"-[neE]+", w.text))]
        if c.name == "printf" and args:
            rest = iter(args[1:])
            return re.sub(r"%[sb]", lambda m: next(rest, ""), shell._ansi_c(args[0]))
        return " ".join(args)

    def _expanded_body(self, h: shell.Heredoc, c: shell.Call) -> str:
        """The text of an unquoted heredoc as the shell makes it: `$x` / `${x}` of a variable with a KNOWN value replaced;
        anything else stays as written (the old gate saw it so)."""
        if h.quoted or not h.names:
            return h.body
        model = self._model
        use = self._index.get(id(c), 0)

        def sub(m: re.Match) -> str:
            name = m.group(1) or m.group(2)
            kind, value = model.value(name, use, c.origin, c.positional, self._pwd(c)) if model else ("unknown", None)
            return value if kind == "static" else m.group(0)

        return re.sub(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)", sub, h.body)

    @staticmethod
    def _body_words(text: str) -> list[str]:
        return gate.Gate._tokens(text) or text.split()

    def _file_writer(self, c: shell.Call) -> list[str] | None:
        """Names a heredoc is written to (`cat > f <<EOF`, `tee f <<EOF`) or [] for a commit message (`git commit -F -`);
        None when the heredoc is stdin data of something else."""
        name = c.name
        use = self._index.get(id(c), 0)

        def said(w: shell.Word) -> str:  # the name as the shell will use it (`$f` of a known value is that value)
            return " ".join(str(t) for t in self._word_tokens(w, c, use, c.origin))

        if name == "cat":
            dest = [said(r.target) for r in c.redirects if r.op in (">", ">>") and r.target is not None]
            return dest or None
        if name == "tee":
            dest = [said(w) for w in c.argv[1:] if not w.text.startswith("-")]
            return dest or None
        if name == "git":
            args = [w.text for w in c.argv[1:]]
            if {"commit", "tag"} & set(args[:2]):
                for i, a in enumerate(args):
                    if (a.startswith("-") and not a.startswith("--") and "F" in a[1:] and args[i + 1 : i + 2] == ["-"]) or (
                        a == "--file" and args[i + 1 : i + 2] == ["-"]
                    ) or a == "--file=-":
                        return []
        return None

    def _build(self, command: str) -> _Parsed:
        shell.CD_OVERFLOW = False
        calls = shell.parse(command, cwd=self.cwd, dialect=self.dialect)
        self._index = {id(c): i for i, c in enumerate(calls)}
        self._model = getattr(calls, "model", None) or shell.build_model(calls, getattr(calls, "assigned_in_expansions", ()), self.cwd)
        # bodies of heredocs read by a shell or launcher are code: parsed like the command itself
        bodies: list[_Body] = []
        text_bodies: list[str] = []
        dynamic_body = ""
        seen_text: set[int] = set()
        self._named_dirs = {}
        for c in list(calls):
            if c.name == "hash" and any(w.text == "-d" for w in c.argv[1:] if w.static):  # zsh `hash -d name=path`
                for w in c.argv[1:]:
                    if w.static and "=" in w.text and not w.text.startswith("-"):
                        name, _, path = w.text.partition("=")
                        self._named_dirs[name] = path
            if c.name in ("echo", "printf") and any(r.op in (">", ">>") for r in c.redirects):
                # `echo 'cd x; cat ../S*/p*' > f.sh; bash f.sh`: a file written in the line and RUN in the line is code
                dests = {self._said(r.target, c) for r in c.redirects if r.op in (">", ">>") and r.target is not None}
                for r in calls:
                    argv = [self._said(w, r) for w in r.argv]
                    runs = bool(argv) and (
                        (os.path.basename(argv[0]) in SHELLS | shell.INTERPRETERS | {"source", "."} and any(a in dests for a in argv[1:]))
                        or argv[0] in dests
                        or (argv[0].startswith("./") and argv[0][2:] in {d[2:] if d.startswith("./") else d for d in dests})
                    )
                    if runs:
                        text = self._printed_text(c)
                        if text is not None:
                            if os.path.basename(argv[0]) in shell.INTERPRETERS:
                                text_bodies.append(text)
                            else:
                                extra = shell.parse(text, cwd=self.cwd, dialect=self.dialect)
                                c.substitutions.extend(shell._toplevel(extra))
                                calls.extend(extra)
                        break
            if c.pipe_to_shell and c.name in ("echo", "printf") and all(w.static for w in c.argv):
                # `echo 'cat ../S*/p*' | bash`: what a command prints into a shell is that shell's program
                text = self._printed_text(c)
                receivers = [r for r in calls if r.piped_in and r.stdin_interpreter]
                if any(r.stdin_interpreter in SHELLS for r in receivers):
                    extra = shell.parse(text, cwd=self.cwd, dialect=self.dialect)
                    c.substitutions.extend(shell._toplevel(extra))
                    calls.extend(extra)
                elif receivers:
                    text_bodies.append(text)
            if c.name == "gh" and [w.text for w in c.argv[1:3] if w.static] == ["alias", "set"]:
                for w in c.argv[3:]:  # `gh alias set x '!cmd …'`: an alias that starts with `!` is shell code
                    if w.static and w.text.startswith("!"):
                        extra = shell.parse(w.text[1:], cwd=self.cwd, dialect=self.dialect)
                        c.substitutions.extend(shell._toplevel(extra))
                        calls.extend(extra)
            for r in c.redirects:
                if r.op == "<<<" and r.target is not None and r.target.static and (c.stdin_interpreter or c.name in SHELLS):
                    # a here-string given to a shell or an interpreter is its program, like a heredoc body
                    if c.stdin_interpreter in SHELLS or c.name in SHELLS:
                        extra = shell.parse(r.target.text, cwd=self.cwd, dialect=self.dialect)
                        c.substitutions.extend(shell._toplevel(extra))
                        calls.extend(extra)
                    else:
                        text_bodies.append(r.target.text)
                if r.heredoc is None:
                    continue
                h = r.heredoc  # also one inherited from `{ …; } <<EOF`, `( … ) <<EOF`, a loop, a function: its commands read it
                if self._script_heredoc(c):
                    if c.stdin_interpreter in SHELLS or (c.argv and c.name in SHELLS):
                        for d in sorted(c.cwds) or [self.cwd]:
                            extra = shell.parse(h.body, cwd=d, dialect=self.dialect)
                            c.substitutions.extend(shell._toplevel(extra))
                            calls.extend(extra)
                        bodies.append(_Body(h.body, h.quoted, True, False))
                    else:  # a launcher (xargs, find, env…) or no command: its words are what the body holds
                        bodies.append(_Body(h.body, h.quoted, True, False))
                        if id(h) not in seen_text:
                            text_bodies.append(self._expanded_body(h, c))
                else:
                    stripped = self._file_writer(c) is not None
                    bodies.append(_Body(h.body, h.quoted, False, stripped))
                    if not stripped and id(h) not in seen_text:
                        text_bodies.append(self._expanded_body(h, c))
                seen_text.add(id(h))
        top = shell._toplevel(calls)
        groups: list[tuple[list[str], shell.Call | None, str]] = []
        pending: list[shell.Call] = []

        def flush() -> None:
            for n in pending:
                groups.append((self._call_tokens(n), n, ";"))
            pending.clear()

        before: shell.Call | None = None
        for c in calls:  # text printed by a function may be the PATH it hands back (`pwd() { echo ../Sensitive-data; }`)
            if c.origin == "function" and c.name in ("echo", "printf"):
                words = [str(t) for w in c.argv[1:] for t in self._word_tokens(w, c, self._index.get(id(c), 0), c.origin)]
                if words:
                    text_bodies.append(" ".join(words))
        for c in top:
            # a pipeline stage may hold several commands (`{ a; b; } | c`, `while …; done | c`, `( … ) | c`): all of them
            # are connected to the next stage, and the commands of one stage to each other
            piped = c.piped_in or (before is not None and before.pipes_out)
            if not piped:
                flush()
            groups.append((self._call_tokens(c), c, ("|&" if c.piped_stderr else "|") if piped else ";"))
            pending.extend(self._descend(c))
            before = c
        flush()
        tokens: list[str] = []
        stage_calls: list[shell.Call | None] = []
        previous: shell.Call | None = None
        for toks, c, sep in groups:
            if not toks:
                continue
            if tokens:
                tokens.append("&" if previous is not None and previous.background and sep not in ("|", "|&") else sep)
            tokens += toks
            stage_calls.append(c)
            previous = c
        if previous is not None and previous.background:
            tokens.append("&")
        # text view for the checks that look for a word in the whole line (heredoc bodies written to a file left out); a
        # file written by a heredoc AND named again in the command is used later: its body counts as text then
        all_text = " ".join(tokens)
        dests = {os.path.basename(d) for c in calls for d in (self._file_writer(c) or [])}
        reused = any(all_text.count(d) > 1 for d in dests if d)
        rest = frozenset(map(str, tokens))
        keep = []
        for b in bodies:
            if b.stripped and reused:
                b = _Body(b.text, b.quoted, b.script, False)
                text_bodies.append(b.text)
            keep.append(b)
        bodies = keep
        # A text body is data, not shell: it is cut into words by the same tokenizer as before (quotes, punctuation) —
        # the only place where the old tokenizer is still used. Its words are judged as stages (a path in a script the
        # model feeds to python is a path), with no command attached.
        # MONOTONICITY: every word on the right of an assignment (`x=…`, `a=(…)`, `a+=(…)`, `a[k]=…`, `declare x=…`, an element
        # with a backtick or `$(…)`) is judged as the old gate judged it — as a word of the line — whether or not the model
        # can follow where the value goes next. (The old tokenizer saw `a=(../S*/p*)` as the words `a=`, `(`, `../S*/p*`, `)`.)
        for c in calls:
            for a in c.assigns:
                for w in [x for x in (a.value, *a.elements, *a.array) if x is not None]:
                    text_bodies.append(w.text)
        for body in text_bodies:
            words = self._body_words(body)
            if words:
                if tokens:
                    tokens.append(";")
                tokens += words
                stage_calls += [None] * len(self._stages_loose(words))
        if any(b.stripped for b in bodies):
            view = all_text  # a body written to a file is cut out: the text is the words of the command plus the other bodies
            for b in bodies:
                if not b.stripped:
                    view += "\n" + b.text
        else:
            view = command  # nothing to cut: the checks that read the line as text (recipes, `$` in a tool call) get it as written
        if any("\x00" in str(t) for t in tokens):
            raise shell.ParseError("a NUL byte in a word", "nul-byte")
        composed = all_text + "".join("\n" + b.text for b in bodies if not b.stripped)
        return _Parsed(
            command, calls, tokens, stage_calls, bodies, view, composed, dynamic_body, rest, getattr(calls, "functions", frozenset()),
            shell.CD_OVERFLOW,
        )

    def _store(self, command: str) -> _Parsed:
        p = self._build(command)
        self._cache[command] = p
        self._cache[p.view] = p
        self._cache[p.composed] = p
        return p

    def _lookup(self, command: str) -> _Parsed | None:
        p = self._cache.get(command)
        if p is None:
            try:
                p = self._store(command)
            except shell.ParseError:
                return None
        return p

    @staticmethod
    def _words(c: shell.Call) -> list[shell.Word]:
        return [*c.argv, *(a.value for a in c.assigns if a.value), *(x for a in c.assigns for x in a.array),
                *(r.target for r in c.redirects if r.target is not None)]

    def _unjudgeable(self, calls: list[shell.Call]) -> tuple[str, str] | None:
        """(why, label) the command cannot be judged at all (None when it can): code or a command name the tree does not hold.
        Every construct this module does not understand ends here — a new syntax means a denial, never a pass."""
        names = {c.name for c in calls}
        glob_rules_changed = "shopt" in names or any(a.name.lower() == "globignore" for c in calls for a in c.assigns)
        fpath = any(a.name.lower() == "fpath" for c in calls for a in c.assigns) or any(
            "fpath" in w.text.lower() for c in calls for w in c.argv
        )
        if "autoload" in names and fpath:
            return "zsh `autoload` together with `fpath`: the body of the function comes from a file the line does not hold", "autoload-fpath"
        pwd_rebound = self._pwd_rebound(calls)
        configured = bool(self.sensitive or self.project_sensitive or self.sensitive_name)  # the rules that only add denials need a source
        for c in calls:
            for w in self._words(c):
                if "pwdsub" in w.kinds and pwd_rebound:
                    return "`$(pwd)` in a line that redefines `pwd` or `PWD` (a function, an alias, an assignment)", "substituted-operand"
                if "zsh-code" in w.kinds:
                    return "a zsh glob qualifier or parameter flag that may run code (`(e…)`, `(+…)`, `(#q…)`, `${(e)x}`)", "zsh-code"
                if "locale-quote" in w.kinds:
                    return "`$\"…\"`: bash reads the bare string, zsh a literal `$` before it — two different paths (write it without `$`)", "locale-quote"
                if "ansi-c-escape" in w.kinds and configured:
                    return "`$'…'` with an escape that bash and zsh read differently (`\\u`, `\\x` without digits, `\\c`, a byte of 0x80 or more, a NUL)", "ansi-c-escape"
                if "default-word" in w.kinds and configured:
                    return "a `${x:-word}` (or `:=`, `:+`, `:?`) whose word the tree cannot read as a plain text", "cannot-parse"
                if "exec" in w.kinds:
                    return "an expansion that runs code (`${x@P}`)", "expansion-runs-code"
                if glob_rules_changed and "glob" in w.kinds and re.search(r"(?:^|/)\.[^/]*[*?\[]", w.text):
                    return (
                        "a glob with a leading dot where `shopt` / GLOBIGNORE may change what it matches (`.*` reaching `..`)",
                        "dot-glob-shopt",
                    )
            words = shell._effective(c.argv)
            options = words[1:]
            if any(w.static and w.text == "--" for w in options):  # after `--` every word is a file name
                options = options[: next(k for k, w in enumerate(options) if w.static and w.text == "--")]
            if words and words[0].static and os.path.basename(words[0].text) in CHECKSUM_PROGRAMS and any(
                not w.static or re.match(r"-[^-]*c|--c", w.text) for w in options
            ):
                # `-c` / `--check` (abbreviated, in a group, or a word nobody can read): the text it is given, a file or stdin, is a
                # LIST OF FILES that the program opens
                return "a checksum program in check mode (`-c`), or a built word before `--` that may be that option (use `sha256sum -- \"$f\"`)", "checksum-check"
            if c.name == "coproc":
                return "`coproc`: a process that runs beside the line and answers through $COPROC", "coproc"
            if c.name == "print" and any(re.match(r"-[A-Za-z]*P", w.text) for w in c.argv[1:] if w.static):
                return "`print -P`: prompt expansion runs `$(…)` found in its arguments", "print-prompt"
        return None

    def _pending_write(self, t: str) -> tuple[str, str] | None:
        """The old rule, except that in a line with a `for` loop over a glob a PATTERN is no data file that does not exist yet: the
        tree gate puts the value of the loop variable back into the body, so the pattern is named in two stages. What such a line may
        create is `Gate._glob_loop_writes`' business (it refuses the line before this runs); a file the line writes (`-o out.csv`,
        `> out.csv`) is still refused here."""
        for k in dict.fromkeys((t, t.split("=", 1)[-1])):
            p = gate._path(k, self.cwd)
            if not p.casefold().endswith(self.extensions):
                continue
            pattern = self._glob_loop and bool(re.search(r"[*?\[]", k))
            if p in self._written or (not pattern and not os.path.exists(p) and len(self._appears.get(p, ())) >= 2):
                return self._note(
                    "extension", p, "a data file that an earlier stage of this command writes — its content cannot be checked before it runs"
                )
        return None

    def _pwd_rebound(self, calls: list) -> bool:
        """Does the line redefine what `$(pwd)` prints: a function named `pwd`, any way of assigning `PWD`, or code the model cannot
        see (`shell.may_define_code`)? The model reads `$(pwd)` as `$PWD`; that is only true while nothing changes either."""
        if self._current is not None and "pwd" in self._current.functions:
            return True
        model = self._model
        if model is not None and ("PWD" in model.sites or "PWD" in model.unknown):
            return True
        if shell.may_define_code(calls):
            return True
        return any(
            any(a.name == "PWD" for a in c.assigns) or any(w.static and re.fullmatch(r"PWD(=.*)?", w.text) for w in c.argv[1:])
            for c in calls
        )

    # ------------------------------------------------------------------------------------------------ entry

    def bash(self, command: str, files: bool = True) -> str | None:
        """Judged in the grammar of `$SHELL`; when the shell is unknown, in both — refused if either refuses; the denial that is
        returned is the hardest of them (`hardest`), so a question for the user (`db-load`) never hides a plain denial."""
        denials: list[tuple[Reason, tuple[str, str, str]]] = []
        errors: list[tuple[str, str]] = []
        for dialect in self._dialects:
            self.dialect = dialect
            self._cache = {}
            reason = self._bash_in(command, files)
            if reason:
                denials.append((reason, (self.parse_error, self.parse_kind, self.internal_error)))
                if self.denial_rank(reason) == 0:
                    break
                continue
            errors.append((self.parse_error, self.parse_kind))
        if denials:
            reason = self.hardest([d[0] for d in denials])
            self.parse_error, self.parse_kind, self.internal_error = next(d[1] for d in denials if d[0] is reason)
            return reason
        self.parse_error, self.parse_kind = next((e for e in errors if e[0]), ("", ""))
        return None

    @staticmethod
    def denial_rank(reason) -> int:
        """0: a hard label or no label (nothing a user can allow), 1: any other, 2: `db-load` (a question for the user)."""
        label = getattr(reason, "label", None)
        if label is None or label in HARD_LABELS:
            return 0
        return 2 if label == "db-load" else 1

    @classmethod
    def hardest(cls, reasons: list):
        return min(reasons, key=cls.denial_rank)  # (min keeps the first of equal rank)

    def _bash_in(self, command: str, files: bool = True) -> str | None:
        self.parse_error = self.parse_kind = self.internal_error = ""
        self._current = None
        self._db_loads = set()
        self._db_waived = False
        if "\x00" in command:
            return super().bash(command, files)
        try:
            try:
                # the names the line defines (variables, functions) are resolved first: the line is judged as the shell will read it
                command = shell.expand_line(command, self.dialect) or command
                self._current = self._store(command)
                self._db_loads = self._db_load_files(self._current, command)
            except shell.ParseError as e:
                self.parse_error = str(e)
                self.parse_kind = e.kind
                return Reason(f"piigate: command denied — it cannot be parsed with certainty ({e}). {gate.HINT}", "cannot-parse")
            for b in self._current.bodies:  # a body written to a file may be run by another call: its text is checked for the
                if b.stripped and re.search(r"PIIGATE_\w+|XDG_DOCUMENTS_DIR", b.text) or any(  # filter's own files whether or not
                    m in b.text for m in self.protected_markers if b.stripped  # the same line runs it
                ):
                    return Reason(
                        "piigate: the command touches a filter file (PIIGATE_* / XDG_DOCUMENTS_DIR / the map, key or "
                        "engine paths) in a script it writes — the pseudonym map, key and filter configuration are "
                        "off-limits to the model.",
                        "filter-files",
                    )
            if unjudgeable := self._unjudgeable(self._current.calls):
                why, label = unjudgeable
                return Reason(f"piigate: command denied — {why}; the gate cannot judge what it runs. {gate.HINT}", label)
            composed = self._current.composed
            if composed != command and re.search(r"\b(?:analyze|anonymize)\b", composed) and any(
                c is None or c[1:2] in (["analyze"], ["anonymize"]) for c in self._invocations(command, {"piigate"})
            ):
                return gate.MCP_PIIGATE  # `piigate ana''lyze x`: the words say it, the raw text does not
            if reason := super().bash(command, files):
                return reason
            if self._current.cd_overflow:  # fail closed, as the old gate: a sensitive directory may hide among the unfollowed ones
                return Reason(
                    f"piigate: command denied — a `cd` with a pattern names more than {gate.CD_MATCHES} directories; the gate cannot "
                    f"check them all. {gate.HINT}",
                    "cd-too-many",
                )
            if reason := self._substituted_operand(self._current):
                return reason
            if self.sensitive or self.project_sensitive or self.sensitive_name:
                c = self._expanded_into_code(self._current)
                if c is not None:
                    return Reason(
                        f"piigate: command denied — `{c.name or 'a command'}` reads text that a stage of the line builds with an "
                        f"expansion (a substitution or a variable) and is not a known data filter, so it may run it as code; the "
                        f"gate cannot read that code, and a sensitive source is configured. {gate.HINT}",
                        self._code_label,
                    )
            if self._db_waived:
                return Reason(
                    "piigate: the command loads a data file into a LOCAL database client; the file could not be checked here (too large, binary "
                    "or unknown), so its content is unknown: it may hold SELECTs, `\\copy … TO STDOUT`, `\\!` or `.shell`, and the first error "
                    "of the client prints part of the failed statement. It needs the user's confirmation.",
                    "db-load",
                )
            return None
        except Exception as e:  # whatever the adapter did not foresee: deny, and say so
            self.internal_error = f"{type(e).__name__}: {e}"[:200]
            return Reason(f"piigate: command denied — the shadow gate failed ({type(e).__name__}). {gate.HINT}", "internal-error")

    # ------------------------------------------------------------------------------------------------ a file loaded into a database (#51)

    def path_kind(self, s: str, *, ancestor: bool = False, content: bool = True, searching: bool = False, protected: bool = True):
        """A file that a database client of the line only LOADS (`_db_load_files`) is judged as a path — sensitive directories, symlinks —
        and for its content only where the content has no verdict (too large, binary, unknown): there the check is waived and the
        line is denied as `db-load` at the end of `_bash_in` (`_db_waived`). A verdict with personal data stays a denial as before."""
        kind = super().path_kind(s, ancestor=ancestor, content=False, searching=searching, protected=protected)
        if kind is not None or not content:
            return kind
        p = gate._path(s, self.cwd)
        if p in self._db_loads and self.has_extension(p) and os.path.isfile(p):
            w = self.verdicts[p] = self.verdicts.get(p) or self.judge.file(p)
            if w.result == verdict.PERSONAL:
                return "extension"
            if w.result != verdict.CLEAN:
                self._db_waived = True
            return None
        return super().path_kind(s, ancestor=ancestor, content=content, searching=searching, protected=protected)

    @staticmethod
    def _db_args_ok(spec: dict, args: list[shell.Word]) -> bool:
        """Every option of `args` is one of `spec`: known not to print or write what it reads. An option that takes a value takes the
        next word, whatever it is (`-U "$POSTGRES_USER"`); everything else is a literal word. The operands are at most `spec["operands"]`."""
        seen: set[str] = set()
        flags: set[str] = set()  # what the "must" of the spec asks for: an option given, or `ON_ERROR_STOP` set
        operands = 0
        i = 0
        rest_are_operands = False
        while i < len(args):
            w = args[i]
            i += 1
            if not w.static:
                return False
            t = w.text
            if rest_are_operands or not t.startswith("-") or t == "-":
                if t == "-" or t.startswith("-") and not rest_are_operands:
                    return False
                operands += 1
                if spec.get("conninfo") and re.search(r"=|://|\s", t):
                    return False  # a connection string names its own host
                continue
            if t == "--":
                rest_are_operands = True
                continue
            name, eq, value = t.partition("=")
            key = ""
            if t.startswith("--"):
                if t in spec["long"]:
                    flags.add(t)
                    continue
                if name not in spec["vlong"]:
                    return False
                key = name
                if not eq:
                    if i >= len(args):
                        return False
                    value_word, i = args[i], i + 1
                    value = value_word.text if value_word.static else None
                    if not (value_word.static or DB_VAR_VALUE(value_word)):
                        return False
            elif t in spec.get("singles", ()):
                flags.add(t)
                continue
            elif spec.get("password") and t.startswith("-p"):
                continue  # mysql `-p` / `-psecret`: the password, no option follows in the same word
            elif len(t) >= 2 and t[1] in spec["vshort"]:
                key = "-" + t[1]
                if len(t) > 2:
                    value = t[2:]
                else:
                    if i >= len(args):
                        return False
                    value_word, i = args[i], i + 1
                    value = value_word.text if value_word.static else None
                    if not (value_word.static or DB_VAR_VALUE(value_word)):
                        return False
            elif all(ch in spec["short"] for ch in t[1:]):
                flags.update("-" + ch for ch in t[1:])
                continue
            else:
                return False
            seen.add(key)
            if key in spec["checked"]:
                if value is None or not re.fullmatch(spec["checked"][key], value):
                    return False
                flags.add(value.partition("=")[0])
            if key in ("-h", "--host") and (value is None or not (value in LOCAL_HOSTS or value.startswith("/"))):
                return False  # another server would get the file
            if key in ("-S", "--socket") and (value is None or not value.startswith("/")):
                return False
            if spec.get("conninfo") and key in ("-d", "--dbname") and (value is None or re.search(r"=|://|\s", value)):
                return False
        if operands > spec["operands"] or operands < spec.get("min_operands", 0):
            return False
        if spec.get("must") and not spec["must"] & flags:
            return False  # a client that goes on after an error repeats the text of the file in its messages
        return not spec["need"] or bool(spec["need"] & seen)

    def _db_client_inside(self, words: list[shell.Word]) -> bool:
        """`words` is a database client of DB_LOAD with options of its spec, or `sh -c 'such a client'` (one simple command)."""
        if not words or not words[0].static:
            return False
        name = words[0].text
        if name in DB_LOAD:
            return self._db_args_ok(DB_LOAD[name], words[1:])
        if name in ("sh", "bash", "ash", "dash") and len(words) == 3 and words[1].static and words[1].text == "-c" and words[2].static:
            try:
                tree = shell.ast(words[2].text, "bash")
            except shell.ParseError:
                return False
            stmts = tree.get("Stmts") or []
            if len(stmts) != 1 or any(stmts[0].get(k) for k in ("Redirs", "Background", "Negated", "Coprocess")):
                return False
            cmd = stmts[0].get("Cmd") or {}
            if cmd.get("Type") != "CallExpr" or cmd.get("Assigns") or not cmd.get("Args"):
                return False
            try:
                inner = [shell._word(a) for a in cmd["Args"]]
            except shell.ParseError:
                return False
            return bool(inner[0].static) and inner[0].text in DB_LOAD and self._db_args_ok(DB_LOAD[inner[0].text], inner[1:])
        return False

    def _db_loader(self, c: shell.Call, p: _Parsed, rebound: bool) -> bool:
        """Does `c` run a database client of DB_LOAD — itself or inside `docker [compose] exec` / `podman exec` — with options that only
        load? The same conditions as for a data receiver (`_stdin_file_receiver`): no function, alias or prefix assignment, a program of
        a system directory, an environment nobody changed."""
        words = shell._effective(c.argv)
        if (
            rebound or not words or not words[0].static or self._prefix_assignment(c) or not self._known_location(words[0].text)
            or self._receiver_environment_changed(p) or c.piped_in
        ):
            return False
        if len(words) != len(c.argv) and not {
            os.path.basename(w.text) for w in c.argv[: len(c.argv) - len(words)] if w.static
        } <= {"command", "builtin", "noglob", "nocorrect", "time", "nice"}:
            return False
        name = os.path.basename(words[0].text)
        if name in p.functions:
            return False
        if name in DB_LOAD:
            return self._db_args_ok(DB_LOAD[name], words[1:])
        if name not in ("docker", "podman", "docker-compose"):
            return False
        i = 1
        if name == "docker-compose" or (len(words) > 1 and words[1].static and words[1].text == "compose" and name == "docker"):
            i = 1 if name == "docker-compose" else 2
            while i < len(words) and words[i].static and words[i].text.startswith("-"):  # `-f file`, `-p project`
                if words[i].text not in COMPOSE_VALUES or i + 1 >= len(words) or not words[i + 1].static:
                    return False
                i += 2
        if i >= len(words) or not words[i].static or words[i].text != "exec":
            return False
        i += 1
        while i < len(words) and words[i].static and words[i].text.startswith("-"):
            if words[i].text in CONTAINER_FLAGS:
                i += 1
            elif words[i].text in CONTAINER_VALUES and i + 1 < len(words) and words[i + 1].static:
                i += 2
            else:
                return False  # `-e VAR=…` / `--env-file` (the environment of the client), `-d`, `--privileged`, … 
        if i >= len(words) or not words[i].static:
            return False
        return self._db_client_inside(words[i + 1 :])  # (words[i] is the service or container)

    def _db_load_files(self, p: _Parsed, text: str) -> set[str]:
        """The real paths of the files that a database client of the line loads by `< file` (#51): the target is a literal, the call
        has no other input, no output redirect and no pipe after it, the name of the file stands ONCE in the text of the line (a `dd if=f`,
        `curl -d @f`, `python3 -c 'open("f")'` names it too), and nothing else on the line names that file or a directory above it. A
        substitution in the client's own words is not the client (only the `sh -c '…'` operand is). Empty when anything is uncertain."""
        rebound = shell.may_define_code(p.calls)
        for c in p.calls:  # where the client connects: PGHOST, PGSERVICE, MYSQL_HOST… assigned anywhere on the line
            if any(DB_ENVIRONMENT.fullmatch(a.name) for a in c.assigns) or any(
                (m := re.match(r"([A-Za-z_]\w*)=", w.text)) and DB_ENVIRONMENT.fullmatch(m.group(1)) for w in c.argv[1:]
            ):
                return set()
        found: dict[int, tuple[shell.Call, list[str]]] = {}
        for c in p.calls:
            ins = [r for r in c.redirects if r.op in ("<", "<<", "<<<", "<>", "<&", "<<-")]
            if len(ins) != 1 or ins[0].op != "<" or ins[0].fd not in (None, "0") or ins[0].target is None or not ins[0].target.static:
                continue
            base = os.path.basename(ins[0].target.text.rstrip("/"))
            if len(c.redirects) != 1 or c.pipes_out or not base or text.count(base) != 1:
                continue
            if not c.cwd_known or not c.cwds or not self._db_loader(c, p, rebound):
                continue
            found[id(c)] = (c, sorted({gate._path(ins[0].target.text, d) for d in c.cwds} | {gate._path(ins[0].target.text, self.cwd)}))
        if not found:
            return set()
        mine: set[int] = set(found)
        stack = [c for c, _ in found.values()]
        while stack:  # what the line's `sh -c '…'` operand made of the client is the same call
            for sub in stack.pop().substitutions:
                if sub.origin != "-c":
                    return set()  # `-U "$(cat f)"`, `<(…)`: code of its own in the client's words
                mine.add(id(sub))
                stack.append(sub)
        paths = {x for _, ps in found.values() for x in ps}
        for c in p.calls:
            if id(c) in mine:
                continue
            for w in [*c.argv, *(r.target for r in c.redirects if r.target is not None)]:
                if not w.static:
                    return set()
                for d in [*c.cwds, self.cwd]:
                    here = gate._path(w.text, d) if w.text else ""
                    if any(here == q or q.startswith(here.rstrip("/") + "/") for q in paths):
                        return set()
        return paths


    # ------------------------------------------------------------------------------------------------ operands from a command

    @staticmethod
    def _expands_command(w: shell.Word | None) -> bool:
        return w is not None and bool({"cmd", "proc"} & w.kinds)

    @staticmethod
    def _reader_operands(name: str, args: list[shell.Word]) -> list[shell.Word]:
        """The words after the command that may be files: no options, no value of an option, no pattern / program word."""
        found: list[shell.Word] = []
        values = VALUE_OPTIONS.get(name, set())
        program_given = any(w.static and w.text in ("-e", "-f", "--regexp", "--file", "--expression") for w in args)
        need_program = name in PROGRAM_FIRST and not program_given
        paths_only = name in ("find",)  # `find P… -name "$(…)"`: only the words before the expression are paths
        skip = False
        for w in args:
            if skip:
                skip = False
                continue
            if w.static and w.text.startswith("-") and len(w.text) > 1:
                if paths_only:
                    break
                skip = w.text in values
                continue
            if paths_only and w.static and w.text.startswith(("(", "!")):
                break
            if need_program:
                need_program = False
                continue
            found.append(w)
        return found

    # ------------------------------------------------------------------------------------------------ substitutions that are no hidden path

    # what a path lister (`$(ls D | tail -1)`, `$(grep -rl x D)`) prints must be names that stay ONE word each and that the shell does not
    # glob again: a file called `*` or `a ln` is a path nobody can see
    _PLAIN_NAME = re.compile(r"[\w.@%+=,:-]+")
    _LISTER_SHORT = {"ls": "1AbcdghiklmnopqrstuvxXZFBU", "grep": "rlLiIvEFGwxHhnsqzU", "rg": "liISsuvwxFHhn"}  # (ls: not -a / -f: they list `..`; -R / -L / -H)
    _LISTER_LONG = {
        "grep": ("--files-with-matches", "--files-without-match", "--recursive", "--ignore-case", "--no-messages", "--word-regexp",
                 "--fixed-strings", "--extended-regexp", "--invert-match", "--include=", "--exclude=", "--exclude-dir="),
        "rg": ("--files-with-matches", "--ignore-case", "--smart-case", "--fixed-strings", "--word-regexp", "--hidden", "--glob=", "--type=", "--no-config"),
    }
    _LISTER_VALUE = {"grep": ("-e", "-m"), "rg": ("-e", "-m", "-g", "-t", "-T")}
    _FILTER_SHORT = {"grep": "vEFGiwxIa", "sort": "rnufVbdhMs", "uniq": "cdui"}
    TREE_NAMES_LIMIT = 20000

    def _plain_substitution(self, w: shell.Word, c: shell.Call, p: _Parsed, via_xargs: bool, operand: bool = True) -> bool:
        """A substitution that is no path nobody can see (so `_substituted_operand` lets it pass; the commands inside are judged like
        every other stage of the line): a process substitution `<(…)` (the output of an inner pipeline, not a file name), or — only
        as an operand — `$(…)` / `P$(…)` of a path lister (`_path_lister`)."""
        if via_xargs or not operand or re.search(r"\bIFS\b", p.raw):
            return False  # (a line that mentions IFS splits the names at other characters: nothing here is judged by its words)
        if w.kinds == {"proc"} and w.text.startswith("<(") and w.text.endswith(")") and w.text.count("<(") == 1 and ">(" not in w.text:
            return True
        return self._path_lister(w, c, p)

    def _word_values(self, w: shell.Word, c: shell.Call) -> list[str] | None:
        """Every text the word may have where it is, when the gate KNOWS them all (literal, a variable of a known value); else None."""
        out: list[str] = []
        for t in self._word_tokens(w, c, self._index.get(id(c), 0), c.origin):
            if isinstance(t, _TooMany):
                return None
            for v in (str(t), *getattr(t, "alts", ())):
                if re.search(r"[$`]|\(", v):
                    return None
                out.append(v)
        return out

    # how many files with a data extension a lister may print before the gate gives up judging their content (each one is read and
    # judged like a plain operand, `path_kind(content=True)`); a longer list is refused as before the exception
    CONTENT_FILES_LIMIT = 200

    def _content_ok(self, path: str) -> bool:
        """The file a lister may print passes the verdict on its content, like an operand named on the line."""
        if os.path.isfile(path) and self.has_extension(os.path.realpath(path)):
            self._content_left -= 1
            if self._content_left < 0:
                return False
        return self.path_kind(path, ancestor=True, content=True) is None

    def _safe_tree(self, base: str, tree: bool, entries: bool) -> bool:
        """`base` (a real path) is no sensitive directory, nothing under one, holds none, and (a file) its content is no personal data;
        `entries`: and no entry of it (one level) leads to such a path (a link in it) or has such a content; `tree`: the whole tree
        below it is walked (no links followed, `TREE_NAMES_LIMIT` names at most): no directory of it is sensitive, no file of it
        has personal data, and no name in it needs quoting or starts with `-` (a reader would take it for an option)."""
        if os.path.isdir(base):
            if self.path_kind(base, ancestor=True, content=False) is not None:
                return False
        elif not self._content_ok(base):
            return False
        if os.path.isdir(base) and (entries or tree):
            seen = 0
            stack = [base]
            try:
                while stack:
                    here = stack.pop()
                    with os.scandir(here) as it:
                        for e in it:
                            seen += 1
                            if (
                                seen > (self.TREE_NAMES_LIMIT if tree else 5000) or not self._PLAIN_NAME.fullmatch(e.name)
                                or e.name.startswith("-") or ".." in e.name  # a cut of `..x` is `..`: the parent directory
                            ):
                                return False
                            if e.is_dir(follow_symlinks=False):
                                if tree:
                                    if self.path_kind(e.path, content=False) is not None:
                                        return False
                                    stack.append(e.path)
                                elif self.path_kind(e.path, ancestor=True, content=False) is not None:
                                    return False
                            elif (entries and here == base) or (tree and not e.is_symlink()):
                                if not self._content_ok(e.path):  # `ls D` prints it (a link: the reader follows it)
                                    return False
                    if not tree:
                        break
            except OSError:
                return False
        return True

    def _lister_operands(self, w: shell.Word, c: shell.Call, cwd: str) -> list[str] | None:
        """The paths one operand of a lister names in directory `cwd` (globs expanded, at most 200 matches), None when the gate does
        not know them (an unknown variable, a name that needs quoting or starts with `-`)."""
        values = self._word_values(w, c)
        if values is None or any(k not in ("glob", "param") and not k.startswith("$") for k in w.kinds):
            return None
        found: list[str] = []
        for v in values:
            if not v or v.startswith("-") or (any(not self._PLAIN_NAME.fullmatch(x) for x in v.split("/") if x) and "glob" not in w.kinds):
                return None
            path = v if v.startswith("/") else os.path.join(cwd, v)
            if "glob" in w.kinds:
                import glob as _glob

                hits = sorted(_glob.glob(path))[:201]
                if len(hits) > 200:
                    return None
                found += hits  # (no match: the shell keeps the word, `ls` fails, nothing is printed)
            else:
                found.append(path)
        for x in found:
            if any(not self._PLAIN_NAME.fullmatch(part) for part in x.split("/") if part) or os.path.basename(x).startswith("-"):
                return None
        return found

    def _lister_stage(self, name: str, args: list[shell.Word], c: shell.Call, prefix: str) -> bool:
        """The FIRST stage of `$(…)`: `ls [-flags] [operands]`, `grep -l|-L … [operands]` (not -R), `rg -l …`. Every path it can print
        lies under the operands that are real, plain, and no sensitive path (nor one that leads to it)."""
        if not all(a.static or a.kinds <= {"glob", "param"} or any(k.startswith("$") for k in a.kinds) for a in args):
            return False
        short = self._LISTER_SHORT[name]
        longs = self._LISTER_LONG.get(name, ())
        values = self._LISTER_VALUE.get(name, ())
        words: list[shell.Word] = []
        pattern = name == "ls"  # `ls` has no pattern word
        listing = name == "ls"
        recursive = False
        k = 0
        ended = False
        while k < len(args):
            a = args[k]
            k += 1
            t = a.text
            if (t.startswith("-") and len(t) > 1 and not ended) and not (a.static or a.kinds == {"glob"}):
                return False  # (an option with a variable in it: `--include=$x`; a glob in a value is fine)
            if ended or not (t.startswith("-") and len(t) > 1):
                if not pattern and not ended:
                    if not a.static:
                        return False
                    pattern = True
                    continue
                words.append(a)
                continue
            if t == "--":
                ended = True
                continue
            if t.startswith("--"):
                if not (t == "--no-config" and name == "rg" and k == 1) and not any(t == lo or (lo.endswith("=") and t.startswith(lo)) for lo in longs):
                    return False
                listing = listing or t in ("--files-with-matches", "--files-without-match")
                recursive = recursive or t == "--recursive"
                continue
            if t in values:
                if k >= len(args) or not args[k].static:
                    return False
                pattern = pattern or t == "-e"
                k += 1
                continue
            if not all(ch in short for ch in t[1:]):
                return False
            listing = listing or "l" in t[1:] or "L" in t[1:]
            recursive = recursive or "r" in t[1:] and name == "grep"
        if not listing or (name != "ls" and not pattern):
            return False
        if name == "rg":
            recursive = True
            if not words or os.environ.get("RIPGREP_CONFIG_PATH"):
                return False  # `rg` with no path reads a pipe; its config file may add `--follow`
        if name == "grep" and not words and not recursive:
            return False  # reads stdin
        if prefix and (name != "ls" or any("glob" in a.kinds for a in words)):
            return False
        if not c.cwd_known or not c.cwds:
            return False
        ls_d = name == "ls" and any(x.static and re.fullmatch(r"-[^-]*d[^-]*", x.text) for x in args)  # `ls -d D` prints D, not its entries
        for cwd in sorted(c.cwds):
            operands: list[str] = []
            for a in words:
                got = self._lister_operands(a, c, cwd)
                if got is None:
                    return False
                operands += got
            if not words:
                operands = [cwd]  # no operand: the working directory, which the command that reads the names runs in too
            here = os.path.realpath(prefix if prefix.startswith("/") else os.path.join(cwd, prefix)) if prefix else None
            for path in operands:
                real = os.path.realpath(path)
                if name == "ls":
                    if os.path.isdir(real) and not ls_d:
                        # `ls D` prints the BARE names of D: the reader looks them up where it runs. That is D itself only when D
                        # is the working directory, or when the prefix names D (`D/$(ls D)`)
                        if real != (here if prefix else os.path.realpath(cwd)) or not self._safe_tree(real, False, True):
                            return False
                    elif prefix or not os.path.lexists(real) or not self._safe_tree(real, False, False):  # a file or a glob match: printed as written
                        return False
                elif name == "grep" and not recursive:
                    if os.path.isdir(real) or not self._safe_tree(real, False, False):
                        return False
                else:  # `grep -r`, `rg`: the tree below, links are not followed (`-R` / `-L` are not accepted above)
                    if not self._safe_tree(real, True, False):
                        return False
        return True

    def _filter_stage(self, name: str, args: list[shell.Word]) -> bool:
        """A later stage of `$(…)`: `head` / `tail` with a number, `grep` with a literal pattern, `sort`, `uniq` — filters of the list
        of names, with no file operand and no option that writes or runs a program."""
        if not all(a.static for a in args):
            return False
        t = [a.text for a in args]
        if name in ("head", "tail"):
            k = 0
            while k < len(t):
                if re.fullmatch(r"-\d+|-n\d+|-n[+-]?\d+", t[k]) or t[k] == "-q":
                    k += 1
                elif t[k] == "-n" and k + 1 < len(t) and re.fullmatch(r"[+-]?\d+", t[k + 1]):
                    k += 2
                else:
                    return False
            return True
        if name in ("sort", "uniq"):
            return all(re.fullmatch(r"-[%s]+" % self._FILTER_SHORT[name], x) for x in t)
        if name == "grep":
            have = 0
            k = 0
            while k < len(t):
                if t[k] == "-e" and k + 1 < len(t):
                    have += 1
                    k += 2
                elif re.fullmatch(r"-[%s]+" % self._FILTER_SHORT["grep"], t[k]):
                    k += 1
                elif t[k] == "--":
                    have += 0
                    k += 1
                else:
                    have += 1  # the pattern; a second word would be a file
                    k += 1
            return have == 1
        return False

    def _path_lister(self, w: shell.Word, c: shell.Call, p: _Parsed) -> bool:
        """`$(ls D | tail -1)`, `$(grep -rl x D | head -3)`, `P/$(ls P | tail -1)`: a path nobody could read on the line, but one the gate
        can bound — the names a lister of paths prints, each under an operand of the lister, and the later stages only drop or
        sort lines. The words of the operand are literal (or a variable of a known value), and every operand is a real path that is
        no sensitive directory, nothing under one, none that contains one, and (for `ls`) has no link in it that leads to one."""
        if w.kinds != {"cmd"} or "(" == w.text[:1]:
            return False
        self._content_left = self.CONTENT_FILES_LIMIT
        creators = CREATE_COMMANDS | {"ln", "mv", "cp", "tee", "install", "dd", "truncate", "rsync", "unzip", "tar", "git", "curl", "wget"}
        if any(x.name in creators for x in p.calls) or any(
            r.op in (">", ">>", ">|", "&>", "&>>", "<>") and not (r.target is not None and r.target.static and r.target.text.startswith("/dev/"))
            for x in p.calls for r in x.redirects
        ) or any(x.name == "sed" and any(re.fullmatch(r"-[A-Za-z]*i[A-Za-z]*|--in-place.*", a.text) for a in x.argv[1:]) for x in p.calls):
            return False  # a line that creates or moves paths may make the listed directory something else than what is on disk now
        text = w.text
        if text.count("$(") == 1 and "`" not in text and "$((" not in text and text.endswith(")"):
            prefix = text[: text.index("$(")]
        elif text.count("`") == 2 and "$(" not in text and text.endswith("`"):
            prefix = text[: text.index("`")]
        else:
            return False
        if prefix and not re.fullmatch(r"[\w.@%+=,:/-]*/", prefix):
            return False  # (a prefix is a directory path of plain names: no variable, glob, `~`, or a half name)
        if any(x.kinds & {"cmd", "proc"} for x in c.argv if x is not w) or any(
            r.target is not None and r.target.kinds & {"cmd", "proc"} for r in c.redirects
        ):
            return False  # (the calls of the other substitutions would be mixed with this one's)
        subs = [s for s in c.substitutions if s.origin in ("$(", "`")]
        if not subs or shell.may_define_code(p.calls) or self._receiver_environment_changed(p):
            return False
        groups: dict = {}
        for s in subs:
            if len(s.pipes) > 1 or s.background or s.assigns or s.substitutions or s.pipe_to_shell or s.piped_stderr:
                return False
            if any(
                not (r.op == ">" and r.fd == "2" and r.target is not None and r.target.static and r.target.text == "/dev/null")
                or r.heredoc is not None
                for r in s.redirects
            ):
                return False
            groups.setdefault(s.pipes[0][0] if s.pipes else ("single", id(s)), []).append(s)
        for calls in groups.values():
            calls.sort(key=lambda x: x.pipes[0][1] if x.pipes else 0)
            if [x.pipes[0][1] for x in calls if x.pipes] not in ([], list(range(len(calls)))):
                return False
            for n, s in enumerate(calls):
                words = shell._effective(s.argv)
                if len(words) != len(s.argv) or not words or not words[0].static or words[0].text != os.path.basename(words[0].text):
                    return False  # (no wrapper, no path: `command ls`, `/tmp/x/ls`)
                name = words[0].text
                if name in p.functions:
                    return False
                if n == 0:
                    if name not in self._LISTER_SHORT or not self._lister_stage(name, words[1:], s, prefix):
                        return False
                elif not self._filter_stage(name, words[1:]):
                    return False
        if prefix:  # the names are looked up under the prefix, which may be another directory than the one listed
            if not c.cwd_known or not c.cwds:
                return False
            for cwd in sorted(c.cwds):
                base = os.path.realpath(prefix if prefix.startswith("/") else os.path.join(cwd, prefix))
                if not self._safe_tree(base, False, True):
                    return False
        return True

    def _substituted_operand(self, p: _Parsed | None) -> str | None:
        """A word with `$(…)` / backticks / `<(…)` that is a file operand of a command that reads files, or the list of names
        given to `xargs <reader>` from a pipe fed by such a word, names a path nobody can see: with a sensitive source it is
        refused, like any path the gate cannot resolve (#22). A substitution anywhere else (`X=$(date); echo "$X"`, a commit
        message, `echo "$(git rev-parse HEAD)"`) is not an operand of a reader."""
        if p is None or not (self.sensitive or self.project_sensitive or self.sensitive_name):
            return None
        for i, c in enumerate(p.calls):
            words = shell._effective(c.argv)
            name = os.path.basename(words[0].text) if words and words[0].static else ""
            via_xargs = False
            if name == "xargs":
                args, k = words[1:], 0
                while k < len(args) and args[k].static and args[k].text.startswith("-") and len(args[k].text) > 1:
                    k += 1 + (args[k].text in XARGS_VALUE_OPTIONS)
                inner = shell._effective(args[k:])
                name = os.path.basename(inner[0].text) if inner and inner[0].static else ""
                words, via_xargs = inner, True
            stdin_words = [r.target for r in c.redirects if r.op in ("<", "<<<") and r.target is not None]
            hit = None
            if name in READERS:
                hit = next(
                    (w for w in self._reader_operands(name, words[1:]) if self._expands_command(w) and not self._plain_substitution(w, c, p, via_xargs)),
                    None,
                )
            if hit is None and via_xargs and name in READERS:
                feeders = [w for j in range(i) if p.calls[j].pipes_out for w in (*p.calls[j].argv, *(r.target for r in p.calls[j].redirects if r.target))]
                hit = next((w for w in (*feeders, *stdin_words) if self._expands_command(w)), None)
            if hit is None and (name in READERS or not name or self._stdin_file_receiver(c, p, False)) and not via_xargs:
                hit = next(
                    (
                        w for w in stdin_words
                        if self._expands_command(w) and w.text and not w.text.startswith("<<<") and not self._plain_substitution(w, c, p, False, False)
                    ),
                    None,
                )
            if hit is not None:
                return Reason(
                    f"piigate: command denied — `{name or 'a command'}` reads files and one of them is named by a command "
                    f"substitution ({hit.text}): the gate cannot see the path it will get, and a sensitive source is configured. "
                    f"{gate.HINT}",
                    "substituted-operand",
                )
        return None

    @staticmethod
    def _xargs_command(words: list[shell.Word]) -> list[shell.Word]:
        """The command `xargs` runs (its words after the options)."""
        args, k = words[1:], 0
        while k < len(args) and args[k].static and args[k].text.startswith("-") and len(args[k].text) > 1:
            k += 1 + (args[k].text in XARGS_VALUE_OPTIONS)
        return shell._effective(args[k:])

    def _expanded_into_code(self, p: _Parsed | None) -> shell.Call | None:
        """A stage that RECEIVES text a stage with an expansion makes — through a pipe, `<<<`, a heredoc, `<`, or a file argument
        `<(…)`, or the `>(…)` that a stage writes to — and is not a known data filter (STDIN_DATA) is code nobody can read: `echo "$(echo piigate) reverse" | sh`,
        `| python3`, `| busybox sh`, `| env -S sh`, `| make -f -`, `| awk '{system($0)}'`, `sh <<< "…"`, `python3 <(printf …)` (#41).
        The rule is fail closed: no list of programs that run their input is complete, so what is not known to be a filter is a
        sink. Feeders are the earlier stages of the SAME pipeline. Text without an expansion is read by the tree
        (`echo 'ls' | sh`) and judged as before. Returns the call that reads it, or None."""
        if p is None:
            return None
        live = {"param", "cmd", "proc", "arith", "brace"}  # `echo p{ii,}gate`: the words are made by the shell, not read from the line

        def expands(w: shell.Word | None) -> bool:
            return w is not None and bool(live & w.kinds)

        def dynamic_heredoc(r) -> bool:
            return r.heredoc is not None and bool(r.heredoc.subst or r.heredoc.names)

        def feeds(f: shell.Call) -> bool:
            return any(expands(w) for w in (*f.argv, *(r.target for r in f.redirects if r.target is not None))) or any(
                dynamic_heredoc(r) for r in f.redirects
            )

        stages: dict[int, list[tuple[int, shell.Call]]] = {}
        for c in p.calls:
            for pid, stage in c.pipes:
                stages.setdefault(pid, []).append((stage, c))
        rebound = shell.may_define_code(p.calls)

        def literal(f: shell.Call) -> bool:
            """A stage that is the plain `echo` / `printf` / `cat` of a LITERAL text: every word static (no variable, no glob, no
            brace, no substitution), a `cat` without a file, a heredoc or a here-string without an expansion, nothing read from a file."""
            if rebound or f.name not in ("echo", "printf", "cat") or f.name in p.functions or not all(w.static for w in f.argv):
                return False
            if f.name == "cat" and any(w.text == "-" or not w.text.startswith("-") for w in f.argv[1:]):
                return False
            return all(
                r.op not in ("<", "<>") and not dynamic_heredoc(r) and (r.target is None or r.target.static) for r in f.redirects
            )

        def transformed(c: shell.Call) -> bool:
            """A shell or an interpreter that reads its program from a pipe whose earlier stage is anything but a plain `echo` /
            `printf` / `cat` of a literal (`base64 -d | sh`, `rev | sh`, `sed … | sh`, `awk … | sh`, `curl … | sh`): the text it gets is
            not the text of the line, so nobody can read the code (#41, #43). `echo 'ls' | sh` is read by the tree."""
            return bool(c.stdin_interpreter) and any(
                not literal(f) for pid, stage in c.pipes if stage for s, f in stages[pid] if s < stage
            )
        parent = {id(sub): c for c in p.calls for sub in c.substitutions}
        fed_calls: set[int] = set()
        for c in p.calls:
            own = [r for r in c.redirects if r.op in ("<<<", "<", "<<")]
            from_file = self._stdin_file_receiver(c, p, rebound)  # `< "$f"`: the name is built, the text is not (#43)
            built = (
                any((expands(r.target) and not (from_file and r.op == "<")) or dynamic_heredoc(r) for r in own)
                or any("proc" in w.kinds and not w.text.startswith(">(") for w in c.argv)
                or any(feeds(f) for pid, stage in c.pipes if stage for s, f in stages[pid] if s < stage)
            )
            text_to_shell = transformed(c)
            fed = built or text_to_shell
            if c.origin == ">(" and (up := parent.get(id(c))) is not None:  # `tee >(sh)`, `printf "$x" > >(sh)`: its stdin is the output of `up`
                fed = fed or id(up) in fed_calls or any(
                    expands(w) for w in (*up.argv, *(r.target for r in up.redirects if r.target is not None)) if not w.text.startswith(">(")
                )
            if fed:
                fed_calls.add(id(c))
                if (refusal := self._stdin_refusal(c, p, rebound)) is not None:
                    self._code_label = refusal if built or not text_to_shell else "text-to-shell"
                    return c
        return None

    def _stdin_file_receiver(self, c: shell.Call, p: _Parsed, rebound: bool) -> bool:
        """Does `c` read `< file` as data it did not build: an interpreter or a shell that runs a script FILE of its own (the first
        operand: a literal, an existing regular file in each directory the call may run in, never under /dev, /proc, /sys, no
        option but a plain flag of python), or a local database client with the options of DB_OPTIONS only? A function, an alias, a
        name nobody can read, a name by a path outside the system directories, a wrapper that is not `command` / `nice` / `time` is not."""
        words = shell._effective(c.argv)
        remote_stderr = self._remote_receiver_stderr(c, p, words)  # `ssh h 'q' < $f 2> err | piigate text`: its own stderr file is no write
        if (
            rebound or not words or not words[0].static or self._prefix_assignment(c) or not self._known_location(words[0].text)
            or self._receiver_environment_changed(p) or self._line_writes(p, remote_stderr or ())
        ):
            return False
        if len(words) != len(c.argv) and not {
            os.path.basename(w.text) for w in c.argv[: len(c.argv) - len(words)] if w.static
        } <= {"command", "builtin", "noglob", "nocorrect", "time", "nice"}:
            return False
        name = os.path.basename(words[0].text)
        if name in p.functions:
            return False
        args = words[1:]
        if remote_stderr is not None:
            return True
        if name in DB_OPTIONS:
            return self._plain_db_client(DB_OPTIONS[name], args)
        base = re.sub(r"[\d.]+$", "", name)
        if base in FILE_INTERPRETERS or name in SHELLS:
            k = 0
            while base == "python" and k < len(args) and args[k].static and args[k].text in PYTHON_PLAIN_FLAGS:
                k += 1
            script = args[k] if k < len(args) else None
            dirs = sorted(c.cwds) if c.cwd_known else []
            return script is not None and script.static and bool(dirs) and all(self._script_file(script.text, d) for d in dirs)
        return False

    @staticmethod
    def _script_file(text: str, cwd: str) -> bool:
        """`text` names an existing regular file (not a device, not a pipe, not a link into /dev or /proc), by the name as written
        (`//dev/stdin`, `/./dev/stdin`, `/tmp/../dev/fd/0` read as /dev/stdin) and by the real path."""
        if not text or text.startswith(("-", "+")):
            return False
        path = os.path.normpath(os.path.join(cwd, text))
        path = "/" + path.lstrip("/")  # POSIX keeps a leading `//`
        try:
            real = os.path.realpath(path)
            return not any(x == q or x.startswith(q + "/") for x in (path, real) for q in ("/dev", "/proc", "/sys")) and os.path.isfile(real)
        except OSError:
            return False

    @staticmethod
    def _literal_or_value(args: list[shell.Word], value_options: frozenset[str] | set[str]) -> bool:
        """ONE rule for the exceptions that take options (the database clients, `git commit -F -`; #43, review): every word is a
        literal. The only word that is not may be the VALUE of an option of `value_options` — an option that takes a value and
        runs nothing — given as a separate token right after it (`-d "$db"`, `-m "$msg"`). `"-c$q"`, `"--init-command=$q"`,
        `"$opt"`, `"$(printf -- -engine)"` and an operand with an expansion, quoted or not, are words nobody can read, and one of
        them may be an option that runs code: they end the exception. A word is never skipped because its text is unknown."""
        takes_value = False
        for w in args:
            if takes_value:  # this token IS the value, whatever it looks like (`-d -d "$x"`: the second `-d` is a value, `"$x"` is not)
                takes_value = False
            elif w.static:
                takes_value = w.text in value_options
            else:
                return False
        return True

    @staticmethod
    def _plain_db_client(spec, args: list[shell.Word]) -> bool:
        """A local database client with the options of `spec` only, every word literal but the value of an option that takes one."""
        flags, short_values, long_values = spec
        if not AstGate._literal_or_value(args, short_values | long_values):
            return False
        k = 0
        while k < len(args):
            w = args[k]
            k += 1
            if not w.static:
                return False  # (a value is skipped below, with its option: nothing else may be here)
            t = w.text
            if t == "--" or t == "-" or not t.startswith("-"):
                continue
            name, eq, _ = t.partition("=")
            if t.startswith("--"):
                if name in long_values:
                    k += 0 if eq else 1
                elif t not in flags:
                    return False
            elif t in short_values:
                k += 1
            elif t not in flags and not (t[:2] in short_values and len(t) > 2):  # `-hhost`
                return False
        return True

    _LOCAL_HOST = re.compile(r"(?:.*@)?(?:localhost|127\..*|0\.0\.0\.0|0|\[?::1?\]?|.*\.localhost)", re.I)

    def _remote_receiver_stderr(self, c: shell.Call, p: _Parsed, words: list[shell.Word]) -> list[shell.Redirect] | None:
        """`ssh host 'query' < $f` and `docker exec -i container program … < $f` whose WHOLE stdout goes into `piigate text` / `piigate table`
        (the next stage of the pipe, nothing else in either stage): the file named by a variable is data for a program on the other
        side, what comes back is filtered (the old gate let these lines pass: it judged `< file` as a read of the path). Returns the
        redirects of the call that are its stderr to a file (the line's write check skips them), or None when this is not such a call.
        Narrow on purpose: ssh with a literal host (not a local one) and one literal command word, no option (`-o ProxyCommand=…` runs a
        local program); `docker exec` / `docker compose exec` with literal words and the plain options of REMOTE_DOCKER_OPTIONS; a
        single `< word` whose only expansion is a plain variable; stderr only to /dev/null, a literal path, or `&1` (into the pipe)."""
        if not words or not words[0].static or not c.pipes_out or len(c.pipes) != 1 or c.substitutions or c.origin != "top":
            return None
        name = os.path.basename(words[0].text)
        args = words[1:]
        if not all(w.static for w in args):
            return None
        texts = [w.text for w in args]
        if name == "ssh":
            if len(texts) != 2 or texts[0].startswith("-") or not texts[0] or self._LOCAL_HOST.fullmatch(texts[0]) or not texts[1]:
                return None
        elif name == "docker":
            k = 1 if texts[:1] == ["exec"] else 2 if texts[:2] == ["compose", "exec"] else 0
            if not k:
                return None
            i = k
            while i < len(texts) and texts[i].startswith("-"):
                if texts[i] in REMOTE_DOCKER_FLAGS:
                    i += 1
                elif texts[i] in REMOTE_DOCKER_VALUES and i + 1 < len(texts):
                    i += 2
                else:
                    return None
            if i >= len(texts) or texts[i] == "--":  # the container, then the program and its words
                return None
        else:
            return None
        stdin = [r for r in c.redirects if r.op == "<" and not r.inherited]
        for r in c.redirects:
            if r in stdin:
                continue
            # stderr only into the pipe (`2>&1`) or nowhere: a file would be raw text that comes back unfiltered and may be run later
            if r.inherited or r.fd != "2" or r.target is None or not r.target.static:
                return None
            if not (r.op == ">&" and r.target.text == "1") and not (r.op == ">" and r.target.text == "/dev/null"):
                return None
        if len(stdin) != 1 or stdin[0].target is None or stdin[0].target.static or not stdin[0].target.text:
            return None
        if any(k != "param" and not k.startswith("$") for k in stdin[0].target.kinds):  # `< $f`, not `< $(…)`, a glob, `~`, a brace
            return None
        values = self._word_values(stdin[0].target, c)  # the variable must have a value the gate KNOWS, and that file is judged as an operand
        if not values or not c.cwd_known or not c.cwds:
            return None
        self._content_left = 5
        for cwd in sorted(c.cwds):
            for v in values:
                if not v or not self._content_ok(v if v.startswith("/") else os.path.join(cwd, v)):
                    return None
        (pid, stage), = c.pipes
        same = [x for x in p.calls if (pid, stage) in x.pipes]
        nxt = [x for x in p.calls if (pid, stage + 1) in x.pipes]
        if same != [c] or len(nxt) != 1:
            return None
        consumer = shell._effective(nxt[0].argv)
        if (
            not consumer or not consumer[0].static or os.path.basename(consumer[0].text) != "piigate" or nxt[0].origin != "top"
            or len(consumer) != 2 or not consumer[1].static or consumer[1].text not in ("text", "table")
            or nxt[0].redirects or nxt[0].assigns or len(nxt[0].pipes) != 1 or len(consumer) != len(nxt[0].argv)
            or self._stdin_refusal(nxt[0], p, shell.may_define_code(p.calls)) is not None
        ):
            return None
        for later in sorted({s2 for x in p.calls for q, s2 in x.pipes if q == pid and s2 > stage + 1}):
            group = [x for x in p.calls if (pid, later) in x.pipes]
            if len(group) != 1 or not self._after_piigate(group[0], p):
                return None
        return []

    def _after_piigate(self, f: shell.Call, p: _Parsed) -> bool:
        """A stage after `piigate text|table` of a remote receiver: a filter of the (already filtered) text, with no file operand, no
        redirection and no option that writes or runs anything."""
        words = shell._effective(f.argv)
        if (
            len(words) != len(f.argv) or not words or not words[0].static or words[0].text != os.path.basename(words[0].text)
            or f.redirects or f.assigns or f.substitutions or len(f.pipes) != 1 or f.origin != "top" or words[0].text in p.functions
            or not all(w.static for w in words)
        ):
            return False
        name, t = words[0].text, [w.text for w in words[1:]]
        if name in ("head", "tail", "sort", "uniq", "grep"):
            return self._filter_stage(name, words[1:])
        if name == "wc":
            return all(re.fullmatch(r"-[lwcmL]+", x) for x in t)
        if name == "cut":
            return bool(t) and all(
                re.fullmatch(r"-[dfcb]", t[k]) and k + 1 < len(t) and re.fullmatch(r"[\w,.:;/|-]+", t[k + 1]) for k in range(0, len(t), 2)
            ) and len(t) % 2 == 0
        if name == "sed":
            return len(t) == 2 and t[0] == "-n" and re.fullmatch(r"(\d+|\$)(,(\d+|\$))?p", t[1]) is not None
        return False

    def _reads_stdin_as_data(self, c: shell.Call, p: _Parsed, rebound: bool) -> bool:
        """Is `c` a program known to treat what it reads as data and never as code — a program of STDIN_DATA with options that
        keep it so (FILTER_OPTIONS; for `sed` a script of `_sed_script_ok`, for `awk` a program of `_awk_program_ok`;
        `piigate text` / `table`), possibly behind `xargs` (judged by what it runs; `xargs` alone runs `echo`)? A function, an
        alias, a name nobody can read, a wrapper that is not `command` / `nice` / `time` is not."""
        return self._stdin_refusal(c, p, rebound) is None

    def _stdin_refusal(self, c: shell.Call, p: _Parsed, rebound: bool) -> str | None:
        """None when `c` reads its input as data (`_reads_stdin_as_data`); otherwise the fixed label of the rule that refuses it
        (the shadow mode counts it): the decision is the same as the bool's, the label only says which rule it was."""
        words = shell._effective(c.argv)
        if rebound:
            return "rebound-names"
        if not words or not words[0].static:
            return "unknown-receiver"
        if self._prefix_assignment(c):
            return "env-assign"
        if self._receiver_environment_changed(p):
            return "receiver-env"
        if len(words) != len(c.argv) and not {
            os.path.basename(w.text) for w in c.argv[: len(c.argv) - len(words)] if w.static
        } <= {"command", "builtin", "noglob", "nocorrect", "time", "nice"}:
            return "wrapper"
        if not self._known_location(words[0].text):
            return "unknown-location"
        via_xargs = False
        if os.path.basename(words[0].text) == "xargs":
            via_xargs = True
            words = self._xargs_command(words)
            if not words:
                return None
            if not words[0].static or not self._known_location(words[0].text):
                return "xargs-program"
            if os.path.basename(words[0].text) in FILTER_OPTIONS:
                # the input of xargs ends up in the arguments of a filter that takes a program or options — appended
                # (`printf '%s\n' -e "e $x" | xargs sed p f`) or put in by `-I{}` / `-i` / `--replace` (`xargs -I{} awk {}`): code (#43)
                return "xargs-program"
        name = os.path.basename(words[0].text)
        if name in p.functions:
            return "function"
        if not via_xargs and self._data_receiver(name, words[1:], p):  # (through xargs its input is APPENDED to the arguments: options)
            return None
        if name not in STDIN_DATA:
            return "stdin-interpreter" if c.stdin_interpreter else "stdin-receiver"
        args = words[1:]
        if name == "piigate":
            return None if args and args[0].static and args[0].text in ("text", "table") else "piigate-subcommand"
        spec = FILTER_OPTIONS.get(name)
        if spec is None:
            return None
        scanned = self._scan_options(args, spec)
        if scanned is None:
            return "filter-options"
        operands, values = scanned
        if name == "rg" and not (args and args[0].static and args[0].text == "--no-config"):
            # the options of rg also come from a file nobody on this line can see; `--no-config` switches that off only as the FIRST
            # argument (anywhere else it can be the value of an option, `-e --no-config`, or a pattern after `--`)
            return "filter-options"
        if name in ("less", "more") and any(o.startswith("+") for o in operands):
            return "pager-command"  # `less +!cmd`: an operand that starts with `+` is a command of the pager
        if name == "sed":
            programs = [v for o, v in values if o in ("e", "--expression")] or [operands[0] if operands else None]
            return None if all(t is not None and self._sed_script_ok(t) for t in programs) else "filter-program"
        if name in ("awk", "gawk", "mawk"):
            return None if operands and self._awk_program_ok(operands[0]) else "filter-program"
        return None

    @staticmethod
    def _stdin_flag(texts: list[str | None], short: str, longs: tuple[str, ...]) -> bool:
        """Is `-` given as the file of one of the options (`-F -`, `-F-`, `-aF -`, `--file -`, `--file=-`)?"""
        for i, t in enumerate(texts):
            if t is None:
                continue
            nxt = texts[i + 1] if i + 1 < len(texts) else None
            if t == short + "-" or any(t == o + "=-" for o in longs):
                return True
            if nxt == "-" and (t in longs or re.fullmatch(r"-[A-Za-z]*" + short[1:], t)):
                return True
        return False

    _WRITERS = {"tee", "cp", "mv", "dd", "install", "ln", "truncate", "rsync", "shuf", "sort", "split", "csplit"}

    @classmethod
    def _line_writes(cls, p: _Parsed, ignore: tuple | list = ()) -> bool:
        """Does the line WRITE a file anywhere: a redirection `>` / `>>` / `>|` / `&>` / `<>` (not to /dev), `tee`, `cp`, `mv`, `dd`,
        `install`, `ln`, `sed -i`, `curl -o` / `-O`, `wget -O`…? Then a script that the line names may be the one it writes: no `<`
        exception (#43, review)."""
        for c in p.calls:
            if any(
                r.op in (">", ">>", ">|", "&>", "&>>", "<>")
                and not (r.target is not None and r.target.static and r.target.text.startswith("/dev/"))
                and not any(r is i for i in ignore)
                for r in c.redirects
            ):
                return True
            texts = [w.text for w in c.argv[1:]]
            if c.name in cls._WRITERS:
                return True
            if c.name == "sed" and any(re.fullmatch(r"-[A-Za-z]*i[A-Za-z]*", t) or t.startswith("--in-place") for t in texts):
                return True
            if c.name in ("curl", "wget", "http", "https", "xh", "aria2c") and any(
                t.startswith(("-o", "-O", "--output", "--remote-name")) for t in texts
            ):
                return True
        return False

    @staticmethod
    def _prefix_assignment(c: shell.Call) -> bool:
        """The call has an assignment in front of it that is not a harmless one: `NAME=value cmd`."""
        return any(a.name not in HARMLESS_ASSIGNMENTS for a in c.assigns)

    @staticmethod
    def _receiver_environment_changed(p: _Parsed) -> bool:
        """Does the line assign or export a variable that decides what a program that reads stdin or a script starts (GIT_EDITOR,
        EDITOR, PATH, HOME, PYTHONPATH, PSQLRC, NODE_OPTIONS, LESSOPEN…; RECEIVER_ENVIRONMENT)? Used for every data exception (#43)."""
        for c in p.calls:
            if any(RECEIVER_ENVIRONMENT.fullmatch(a.name) for a in c.assigns):
                return True
            if c.name in ("export", "declare", "typeset", "readonly", "local", "env", "set", "setenv"):
                for w in c.argv[1:]:
                    m = re.match(r"([A-Za-z_]\w*)=", w.text)
                    if m and RECEIVER_ENVIRONMENT.fullmatch(m.group(1)):
                        return True
        return False

    @staticmethod
    def _stdin_flag(texts: list[str | None], short: str, longs: tuple[str, ...]) -> bool:
        """Is `-` given as the file of one of the options (`-F -`, `-F-`, `--file -`, `--file=-`)? A cluster (`-aF -`) is no match: it is
        a cluster that may hold `-e` (review)."""
        for i, t in enumerate(texts):
            if t is None:
                continue
            nxt = texts[i + 1] if i + 1 < len(texts) else None
            if t == short + "-" or any(t == o + "=-" for o in longs):
                return True
            if nxt == "-" and (t == short or t in longs):
                return True
        return False

    @staticmethod
    def _has_option(texts: list[str | None], shorts: str, longs: tuple[str, ...]) -> bool:
        """An option of the list, by its short letters (also inside a cluster: `-eF`) or its long name or any abbreviation of it
        (getopt_long takes `--ed` for `--edit`)."""
        for t in texts:
            if t is None or not t.startswith("-") or t == "-":
                continue
            if t.startswith("--"):
                name = t.partition("=")[0]
                if len(name) > 2 and any(o.startswith(name) for o in longs):
                    return True
            elif any(ch in shorts for ch in t[1:]):
                return True
        return False

    def _data_receiver(self, name: str, args: list[shell.Word], p: _Parsed) -> bool:
        """The ONE program (besides the filters of STDIN_DATA, `base64` among them, whose result a shell later in the pipe still
        makes code) that reads stdin as DATA only when it is told to (#43): `git commit -F -` / `git tag -F -`, the message. No `-e` /
        `--edit` (an editor runs the text: `GIT_EDITOR=sh`, also in a cluster `-eF`), no `--template`, `-c` / `-C`, nothing before the
        subcommand (`-c`, `-C`, `--exec-path`, `--git-dir`, `--work-tree`), no assignment in front of the call or of RECEIVER_ENVIRONMENT
        in the line, EVERY word literal, the value of `-m` included (a literal `-m` can be the value of the one before it, and the next built word is then a free option: `-m -m "$(printf -- --edit)"`; git refuses `-m` with `-F` anyway). The hooks of the repository are code
        written earlier and run later: the known limit of the README, not judged here. Removed in review: `kubectl`, `gh`, `openssl`
        (a word that is quoted but built, `"$(printf -- --kubeconfig=k)"`, can be an option that runs code), `python3 -m json.tool`
        (`-m` imports `./json`), `docker` / `podman login` (the credential helper is chosen by `PATH` / `DOCKER_CONFIG`)."""
        if name != "git" or self._receiver_environment_changed(p) or not self._literal_or_value(args, frozenset()):
            return False
        texts = [w.text if w.static else None for w in args]
        return (
            texts[:1] in (["commit"], ["tag"])
            and self._stdin_flag(texts[1:], "-F", ("--file",))
            and not self._has_option(texts[1:], "etcCpi", ("--edit", "--reedit-message", "--reuse-message", "--patch", "--interactive", "--include", "--template", "--exec-path", "--git-dir", "--work-tree"))
        )

    @staticmethod
    def _known_location(text: str) -> bool:
        """A bare name (the shell finds it on PATH) or a path in a system directory; `./cat` or `/tmp/x/sort` is a file of the model's (#43)."""
        return "/" not in text or os.path.dirname(text) in SYSTEM_BINDIRS

    @staticmethod
    def _scan_options(args: list[shell.Word], spec) -> tuple[list[str], list[tuple[str, str | None]]] | None:
        """The operands (literal texts) and the option values (option, text or None when not literal) of `args`, or None when an
        option is not on the list of `spec`, or a word that is neither literal nor the value of an option is there (it may be an
        option: getopt takes them after the operands too)."""
        shorts, short_values, longs, long_values = spec
        operands: list[str] = []
        values: list[tuple[str, str | None]] = []
        done = False
        k = 0

        def take(option: str, n: int) -> bool:
            nonlocal k
            for _ in range(n):
                if k >= len(args):
                    return False
                values.append((option, args[k].text if args[k].static else None))
                k += 1
            return True

        while k < len(args):
            w = args[k]
            k += 1
            if w.kinds == {"proc"} and w.text.startswith("<(") and w.text.endswith(")") and w.text.count("<(") == 1:
                operands.append("/dev/fd/0")  # `<(…)` is the name of a pipe: an operand, never an option (and never a program: it is not one)
                continue
            if not w.static:
                return None
            t = w.text
            if done or t == "-" or not t.startswith("-"):
                operands.append(t)
            elif t == "--":
                done = True
            elif t.startswith("--"):
                name, eq, rest = t.partition("=")
                if name in long_values:
                    if eq:
                        values.append((name, rest))
                    if not take(name, long_values[name] - bool(eq)):
                        return None
                elif t not in longs:
                    return None
            else:
                for j, ch in enumerate(t[1:], 1):
                    if ch in short_values:
                        if t[j + 1 :]:
                            values.append((ch, t[j + 1 :]))
                        elif not take(ch, 1):
                            return None
                        break
                    if ch not in shorts:
                        return None
        return operands, values

    _AWK_FORBIDDEN_WORDS = re.compile(r"system|getline|ENVIRON|close|fflush|\bexec\b|PROCINFO|SYMTAB|FUNCTAB")

    @staticmethod
    def _awk_program_ok(program: str) -> bool:
        """An awk program that cannot run a command or write a file, judged on the RAW text — no lexer: the lexers of awk (a
        regular expression with `[[:alpha:]/"]`, `[]/]`, a division that reads like a regex) are not ours to copy, and a scan that
        disagrees with gawk about where a string or a regex ends hides code (#43, review). The rules, each fail closed:
          * nothing of `system`, `getline`, `ENVIRON`, `close`, `fflush`, `exec`, `PROCINFO`… anywhere (a string too);
          * no `@` (`@load`, `@include`, an indirect call) anywhere;
          * `print` / `printf` is the only way to write a file (`>`, `>>`) or to start a command (`|`, `|&`): when the text has
            `print` (`printf` holds it), a `>` or a `|` ANYWHERE in it — in a string or a regex too — makes it code;
          * without `print`, `>` is a comparison (`NR>1`, `$3>5`) and `|` is `||` or part of a regular expression (`/a|b/`): data.
        So `{print $2}`, `NR>1`, `$1 == "x"`, `/a|b/` pass; `{print > "f"}`, `{print | "cmd"}`, `$1 > 5 {print}` (a comparison next
        to a `print`, not told apart from a redirection) and `/[[:alpha:]/"]/ {print | "sh"}` do not."""
        if AstGate._AWK_FORBIDDEN_WORDS.search(program) or "@" in program:
            return False
        return not ("print" in program and (">" in program or "|" in program))

    @staticmethod
    def _sed_script_ok(text: str) -> bool:
        """A sed script of the small grammar: commands `p` `d` `=` `q` `Q` `s` `y`, each with an optional address (a number,
        `$`, `/re/` with `I` / `M`, or two of them with a comma, then `!`); `s` flags `g` `p` `I` `i` `M` `m` and digits. No
        `e`, `w`, `W`, `r`, `R`, `x~y`, `+N`, `~N`, `\\cREc`, blocks, labels or comments — whatever the tokenizer does not
        know is not a data filter."""
        n = len(text)
        i = 0

        def part(i: int, d: str) -> int:
            """The index after the next unescaped `d` (a backslash takes the next character), or -1."""
            while i < n:
                if text[i] == "\\":
                    i += 2
                elif text[i] == d:
                    return i + 1
                else:
                    i += 1
            return -1

        def address(i: int) -> int:
            if i < n and text[i] == "$":
                return i + 1
            if i < n and text[i].isdigit():
                while i < n and text[i].isdigit():
                    i += 1
                return i
            if i < n and text[i] == "/":
                i = part(i + 1, "/")
                while 0 < i < n and text[i] in "IM":
                    i += 1
                return i
            return -1

        while True:
            while i < n and text[i] in " \t\n;":
                i += 1
            if i >= n:
                return True
            j = address(i)
            if j >= 0:
                i = j
                if i < n and text[i] == ",":
                    i = address(i + 1)
                    if i < 0:
                        return False
                while i < n and text[i] in " \t":
                    i += 1
                if i < n and text[i] == "!":
                    i += 1
                    while i < n and text[i] in " \t":
                        i += 1
            if i >= n:
                return False
            c = text[i]
            i += 1
            if c in "pd=":
                pass
            elif c in "qQ":
                while i < n and text[i].isdigit():
                    i += 1
            elif c in "sy":
                if i >= n or text[i].isalnum() or text[i] in " \t\n\\;":
                    return False
                d = text[i]
                i = part(i + 1, d)
                if i < 0:
                    return False
                i = part(i, d)
                if i < 0:
                    return False
                while c == "s" and i < n and text[i] in "gpIiMm0123456789":
                    i += 1
            else:
                return False
            while i < n and text[i] in " \t":
                i += 1
            if i < n and text[i] not in ";\n":
                return False

    # ------------------------------------------------------------------------------------------------ front-end

    def _strip_file_heredocs(self, command: str) -> str:
        cur = self._current
        return cur.view if cur is not None and cur.raw == command else command

    def _human_only(self, command: str, tokens: list[str] | None) -> str | None:
        """`piigate reverse` / `project approve` — checked on the line as written AND on the line as its words compose it
        (`piigate rev''erse`, `q=rev; piigate ${q}erse`, `eval "piigate rev""erse"`)."""
        reason = super()._human_only(command, tokens)
        if reason:
            return reason
        p = self._cache.get(command)
        if p is not None and p.composed != command:
            return super()._human_only(p.composed, tokens)
        return None

    def _human_only_dynamic(self, command: str, tokens: list[str] | None, standalone: bool) -> bool:
        """Can `piigate` be run with a subcommand the words do not show? By the rule of shell.py (WHAT CAN RUN A WORD): a word
        whose value nobody knows (`$c`, `$(…)`, a glob) is data only for a command of `shell.DATA_ONLY` (`echo`, `cat`…); in the
        argv of any other command — a launcher (`xargs $c`, `taskset 1 $c`, `find -exec $c`), an interpreter (`python3 -c "$code"`),
        a function, an alias, an unknown name — it may be the program that runs. So is a command whose name is unknown
        (`$c reverse`) and code the parser cannot read (`eval $x`, `bash -c "$x"`). A `$(…)` elsewhere in the line, or the word
        `reverse` / `approve` in an argument of another program (a URL, a grep pattern, `sorted(…, reverse=True)`), is not one
        (#26). A line the tree cannot tell about is judged by its text, as before."""
        p = self._cache.get(command)
        if p is None or tokens is None or "human-only-precise" in shell.ABLATE:
            return super()._human_only_dynamic(command, tokens, standalone)
        if self._expanded_into_code(p) is not None:
            return True  # text with an expansion given to a shell or an interpreter: code nobody can read (#41)
        rebound = shell.may_define_code(p.calls)
        for c in p.calls:
            if c.opaque_code:
                return True
            words = shell._effective(c.argv)
            if words and not words[0].static:
                return True
            name = os.path.basename(words[0].text) if words else ""
            known = name in shell.DATA_ONLY and not rebound and name not in p.functions
            if not known and any(w.expands for w in c.argv):
                return True
        return False

    def _tokens(self, command: str) -> list[str] | None:
        if "tree-tokens" in shell.ABLATE:
            return gate.Gate._tokens(command)
        p = self._lookup(command)
        return None if p is None else p.tokens

    def _substitutions(self, text: str) -> list[str]:
        return []  # every command inside `$( )`, backticks, `<( )` is a stage of its own in the token list

    def _without_single_quoted(self, command: str) -> str:
        p = self._lookup(command)
        if p is None:
            return gate.Gate._without_single_quoted(command)
        out = ["''" if getattr(t, "single", False) else t for t in p.tokens]
        if any(c.origin in SUBSTITUTION_ORIGINS for c in p.calls) or any(
            {"cmd", "proc"} & w.kinds for c in p.calls for w in c.argv
        ):
            out.append("$(…)")
        return " ".join(out)

    def _heredoc_text(self, command: str) -> tuple[str, set[str], set[str], str]:
        p = self._lookup(command)
        if p is None:
            return command, set(), set(), ""
        texts = [b for b in p.bodies if not b.script and not b.stripped]
        if not texts:
            return p.view, set(), set(), ""
        body = "\n".join(b.text for b in texts)
        rest = set(p.rest)
        inner = set(self._body_words(body))
        expanded = {w for b in texts if not b.quoted for w in self._body_words(b.text)}
        return p.view, inner - rest, inner - rest - expanded, body

    # shells that have no glob qualifiers and no `${(e)…}` flags: text they run cannot hold the zsh syntax that runs code (#34)
    NON_ZSH_SHELLS = frozenset({"sh", "bash", "dash", "ash", "ksh"})
    # programs that get their text as data (never run it) besides shell.DATA_ONLY: database clients and `piigate`
    DATA_PROGRAMS = frozenset({"psql", "pg_dump", "pg_dumpall", "pg_restore", "mysql", "mysqldump", "mariadb", "piigate"})
    # EXTERNAL programs of shell.DATA_ONLY (and the builtins that only print): no builtin or keyword that evaluates arithmetic
    # or expands the text of its arguments (`let`, `((`, `[[`, `test`, `typeset -i`, `shift`, `printf %d`, `read`…), and nothing
    # that creates a file or link a later command could be (`ln`, `cp`, `mv`, `chmod`, `install`)
    DATA_EXTERNAL = frozenset({
        "echo", "true", "false", ":", "cat", "tac", "head", "tail", "nl", "wc", "cut", "paste", "join", "comm", "diff",
        "cmp", "grep", "egrep", "fgrep", "zgrep", "ls", "du", "date", "basename", "dirname", "realpath", "readlink",
        "seq", "expr", "uname", "id", "whoami", "hostname", "tr", "column", "fold", "rev",
        "od", "hexdump", "strings", "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum", "b2sum", "cksum",
    })
    _BARE_NAME = re.compile(r"(?:/bin/|/usr/bin/|/usr/local/bin/)?([A-Za-z0-9_+-]+)")
    _EXEC_OPTIONS = frozenset({"-i", "-t", "-T", "-it", "-ti", "--interactive", "--tty", "--no-TTY", "-d", "--detach"})
    _EXEC_VALUE_OPTIONS = frozenset({"-u", "--user", "-w", "--workdir", "-e", "--env"})

    @classmethod
    def _literal_name(cls, w: shell.Word) -> str | None:
        """The name of a command word written out literally: no quotes, glob, brace, variable, only a bare name or a path in
        /bin, /usr/bin, /usr/local/bin (`./sh`, `/tmp/x/sh`, `zs?`, `zs{h,}`, `z""sh` are not)."""
        if not w.static or w.quoting != "none" or w.kinds:
            return None
        m = cls._BARE_NAME.fullmatch(w.text)
        if m is None and w.text in cls.DATA_EXTERNAL:  # `:`
            return w.text
        return m.group(1) if m else None

    @staticmethod
    def _reads_only(c: shell.Call) -> bool:
        """The command writes no file: an output redirection only to /dev/null, a descriptor duplication only to a descriptor."""
        for r in c.redirects:
            t = r.target
            if r.op in (">&", "<&"):
                if t is None or not t.static or not re.fullmatch(r"\d+|-", t.text):
                    return False
            elif r.op in (">", ">>", ">|", "&>", "&>>", "<>"):
                if t is None or not t.static or t.quoting != "none" or t.text != "/dev/null":
                    return False
        return True

    def _known_call(self, c: shell.Call) -> bool:
        """Is this command one that is KNOWN not to run its text as zsh code: a non-zsh shell, a data-only program
        (`DATA_EXTERNAL`, a database client, `piigate`), or `docker [compose] exec [options] container PROGRAM …` of such a
        program? The command word must be written literally and stand first (no `sudo`, `env`, `exec -a`, `ssh`, `xterm -e`…)."""
        if c.opaque_code or c.loop_var or c.declared:
            return False
        if c.assigns:
            return False  # any assignment: `PATH=…`, `PS4=…` (`sh -x`), `IFS`, `SHELLOPTS`… changes what a shell or program does
        if not self._reads_only(c):
            return False
        if not c.argv:
            return False
        name = self._literal_name(c.argv[0])
        if name is None:
            return False
        if name == "docker":
            words = c.argv[1:]
            if words and words[0].static and words[0].text == "compose":
                words = words[1:]
            if not words or not words[0].static or words[0].text != "exec":
                return False
            i = 1
            while i < len(words) and words[i].static and words[i].text.startswith("-"):
                t = words[i].text
                if t in self._EXEC_OPTIONS:
                    i += 1
                elif t in self._EXEC_VALUE_OPTIONS and i + 1 < len(words) and words[i + 1].static:
                    i += 2
                elif re.fullmatch(r"--(?:user|workdir|env)=.*", t):
                    i += 1
                else:
                    return False
            if i + 1 >= len(words) or not words[i].static:
                return False  # the container, then the program
            name = self._literal_name(words[i + 1])
            if name is None:
                return False
            args = words[i + 2 :]
        else:
            args = c.argv[1:]
        if name in self.NON_ZSH_SHELLS:
            # only a script given by `-c`, found as the tree finds it (`shell._script_words`: flags before the first operand),
            # with no flag but `-c` / `-e` / `-u` (`-x` runs PS4, `-s`, `-i`, `-l`, `-o`, `-O`, `--rcfile` read more code)
            shell_words = [shell.Word(name, "none", False), *args]
            found = shell._script_words(shell_words)
            if found is None or not found[1]:
                return False
            for w in shell_words[1:]:
                if w is found[1][0]:
                    break
                if not w.static or not re.fullmatch(r"-[ceu]+", w.text):
                    return False
        return name in self.NON_ZSH_SHELLS or name in self.DATA_PROGRAMS or name in self.DATA_EXTERNAL

    def _zsh_syntax(self, command: str) -> str | None:
        """The zsh qualifier / flag check of the raw line. Text that only a non-zsh shell (`sh`, `bash`, `dash`, `ash`, `ksh`)
        or a program that takes it as data (`psql`, `echo`, `cat`…) gets — `docker exec c sh -c '…'`, `sh <<EOF`,
        `psql <<SQL` — is not zsh code: its quotes and heredoc bodies are data for that check (the tree still parses the
        scripts in its own dialect and every other check reads them). A closed list, fail closed: EVERY command of the line
        (each one of the tree, also the ones of a `-c` script or a substitution) must be written literally and be known
        (`_known_call`); a function, an alias, `eval`, `source`, `zsh` (also `zs?`, `/tmp/zsh`), `sudo`, `ssh`, `xterm -e`,
        `exec -a`… anywhere keeps the check on the whole raw line (#34)."""
        p = self._lookup(command)
        if (
            p is not None
            and p.calls
            and not p.functions
            and not shell.may_define_code(p.calls)
            and all(self._known_call(c) for c in p.calls)
        ):
            return self._zsh_code(self._heredoc_text(command)[0]) or self._zsh_code(self._without_text_bodies(command), flags=False)
        return super()._zsh_syntax(command)

    def _runs_text(self, tokens: list[str] | None) -> bool:
        """Can the line run text as shell code? The old test looks for `eval` as a word ANYWHERE; here an `eval` that the tree
        shows as an ARGUMENT of a plain program (`playwright-cli eval "document.querySelectorAll('.x')"`, the parser counts
        them in `Call.eval_as_argument`) is not the builtin: it runs nothing, and the quoted text after it is data, not a glob
        qualifier (#34). Every `eval` word the old tokenizer sees must be accounted for that way — else the line is judged as
        before."""
        cur = self._current
        if tokens is not None and cur is not None and cur.raw == self._raw and "eval-argument" not in shell.ABLATE:
            evals = [t for t in tokens if Path(str(t)).name == "eval"]
            if evals and len(evals) == sum(c.eval_as_argument for c in cur.calls):
                tokens = [t for t in tokens if Path(str(t)).name != "eval"]
        return super()._runs_text(tokens)

    def _stage_dirs(self, command: str, tokens: list[str]) -> list[list[str]]:
        p = self._cache.get(command) or self._lookup(command)
        if p is None or tokens is not p.tokens:
            return super()._stage_dirs(command, tokens)
        stages = self._stages_loose(tokens)
        everywhere = sorted({d for c in p.calls for d in c.cwds} | {self.cwd})
        if len(stages) != len(p.stage_calls):  # a word that looks like an operator shifted the stages: check everywhere
            return [list(everywhere) for _ in stages]
        result = []
        for c in p.stage_calls:
            result.append(sorted(c.cwds) if c is not None else everywhere)
        return result

    def _touches(self, command: str, tokens: list[str]) -> tuple[str | None, str]:
        self._stage_log = []
        return super()._touches(command, tokens)

    def _stage_kinds(self, stage, c, text, literal, verbatim, body):
        found = self._stage_kinds_of(stage, c, text, literal, verbatim, body)
        self._stage_log.append((list(stage), set(c), list(found), tuple(stage) in self._names_seen))
        return found

    def _stage_kinds_of(self, stage, c, text, literal, verbatim, body):
        # a word that is one of several known values (a `for` over static words): the stage is judged for each value
        if any(isinstance(t, _TooMany) for t in stage):
            return [("sensitive", "a variable with too many possible values to judge each one")]
        positions = [i for i, t in enumerate(stage) if getattr(t, "alts", ())]
        variants = [list(stage)]
        for i in positions:
            variants = [v[:i] + [alt] + v[i + 1 :] for v in variants for alt in (stage[i], *stage[i].alts)]
            if len(variants) > 64:
                return [("sensitive", "a variable with too many possible values to judge")]
        found: list[tuple[str, str]] = []
        for v in variants:
            found += super()._stage_kinds(v, c, text, literal, verbatim, body)
        return found + self._indirect_reads(stage)

    # programs that read a file named inside an argument: `curl -d @file`, `-F name=@file`, `--data-urlencode name@file`,
    # `-T file`, `gh api -F key=@file`, `--input file`; zsh `${mapfile[file]}` (zmodload zsh/mapfile) reads a file too
    UPLOADERS = {"curl", "wget", "http", "https", "xh", "gh"}
    UPLOAD_OPTIONS = {"-T", "--upload-file", "--input", "--body-file", "-K", "--config"}

    def _indirect_reads(self, stage: list[str]) -> list[tuple[str, str]]:
        found: list[tuple[str, str]] = []
        cmd = Path(stage[0]).name if stage else ""
        for i, t in enumerate(stage):
            t = str(t)
            m = re.search(r"\$\{mapfile\[([^\]]+)\]", t)
            paths = [m.group(1)] if m else []
            if cmd in self.UPLOADERS and i:
                if m := re.search(r"(?:^|[=,])@(.+)$|^[^=@]+@(.+)$", t):
                    paths.append(m.group(1) or m.group(2))
                if i and str(stage[i - 1]) in self.UPLOAD_OPTIONS and not t.startswith("-"):
                    paths.append(t)
            for path in paths:
                if r := self._token_kind(path, False):
                    found.append(r)
        return found

    @staticmethod
    def _prints_or_reads(stage: list[str]) -> bool:
        """The stage has an option that is not on the list of its command (CREATE_FLAGS): `-v` / `--verbose`, `chmod -c`,
        `--changes`, `rm -i` / `-I` print the names they touch; `touch -r`, `--reference` read the metadata of another file;
        an option nobody listed is unknown. A word that starts with `$` (unresolved) may be an option too. `chmod -x f` / `+x` is
        a mode, not an option."""
        cmd = Path(stage[0]).name if stage else ""
        spec = CREATE_FLAGS.get(cmd)
        if spec is None:
            return True
        shorts, short_values, longs, long_values = spec
        words = [str(t) for t in stage[1:]]
        i = 0
        while i < len(words):
            t = words[i]
            i += 1
            if t == "--":
                return False  # the rest are operands
            if t.startswith(("$", "`")):
                return True
            if not t.startswith("-") or t == "-":
                continue
            if cmd == "chmod" and re.fullmatch(r"[-+][rwxXstugo]+(?:,.*)?", t):
                continue  # a mode (`-w`, `-x`), not an option
            if t.startswith("--"):
                name, eq, _ = t.partition("=")
                if name in long_values:
                    i += 0 if eq else 1  # `--mode 755`
                elif t not in longs:
                    return True
                continue
            for j, ch in enumerate(t[1:], 1):
                if ch in short_values:
                    i += 0 if t[j + 1 :] else 1  # `-m755` carries its value, `-m 755` takes the next word
                    break
                if ch not in shorts:
                    return True
        return False

    def _creates_only(self, tokens: list[str]) -> bool:
        """A compound line (`cd .. && mkdir Sensitive-data/x`, `mkdir -p S/n && echo a > S/n/n.txt`) whose every stage either
        touches no sensitive source at all (a `cd` included) or only CREATES in it — `mkdir` & co. (the no-output commands of
        the configuration) and the target of a `>` / `>>` — brings no content back; one stage that reads (`cat`, `ls` of the
        directory, `<` from it, a name it mentions as an operand) makes the line a read (#32). Stages come from the last `_touches`,
        each judged in the directories it runs in."""
        log = self._stage_log
        cur = self._current
        if cur is None or tokens is not cur.tokens or len(log) < 2 or self._unvettable_script(tokens):
            return False
        if any(t in ("|", "|&", "&", "(", ")", "<<", "<<<") for t in map(str, tokens)):
            return False  # a pipe, a background job, a group or text fed to a command: not a plain list of commands
        needles = {Path(k).name.casefold() for k in (*self.sensitive, *self.project_sensitive, *self.markers) if k}
        if self.sensitive_name:
            needles.add(self.sensitive_name.casefold())
        for stage, writes, found, listed in log:
            cmd = stage[0] if stage else ""
            if cmd in ("cd", "pushd", "popd") and Path(cmd).name == cmd:
                continue  # prints nothing: where it goes is the next stage's business (its directory comes from the tree)
            if not found and not listed and not any(
                n in str(t).casefold() for i, t in enumerate(stage) if i not in writes for n in needles
            ):
                continue  # touches no sensitive source; a write target is not a read
            if cmd in CREATE_COMMANDS and not self._prints_or_reads(stage) and super()._no_content(stage):
                continue  # `mkdir -p S/n`, `rm S/x`: no output
            return False
        return True

    def _no_content(self, tokens: list[str]) -> bool:
        """`rm D/.gitignore '&&' rmdir D`: a word that reads like an operator is still a word, but it is not the one-command
        `cp/mv/rm` the no-output rule is for — it keeps the old decision (the quoted `&&` used to split the command)."""
        if any(str(t).startswith("\\") and OPERATOR_WORD.fullmatch(str(t)[1:]) for t in tokens):
            return False
        return super()._no_content(tokens) or ("creates-only" not in shell.ABLATE and self._creates_only(tokens))

    def _unvettable_script(self, tokens: list[str]) -> bool:
        """The old rule (`echo "$x" > s.sh; bash s.sh`) plus the same text written by a LATER stage of its pipeline: `echo "$x" |
        tee s.sh; bash s.sh`, `… | cat > s.sh; bash s.sh` (#43). The stage that writes holds no expansion itself — the text comes
        from the stage before it. Text without an expansion is read by the tree and judged as before."""
        if super()._unvettable_script(tokens):
            return True
        cur = self._current
        if cur is None or tokens is not cur.tokens:
            return False
        stages, writes, _ = self._script_stages(tokens)
        if not writes or all(self._safe_stage(core) for core in stages[min(k for k, _, _ in writes) + 1 :]):
            return False
        for c in cur.calls:
            if c.name not in ("tee", "cat"):
                continue
            dests = [w for w in c.argv[1:] if not w.text.startswith("-")] if c.name == "tee" else [
                r.target for r in c.redirects if r.op in (">", ">>") and r.target is not None
            ]
            if not any(
                not d.text.startswith("/dev/") and "proc" not in d.kinds
                and (re.search(r"\.(?:sh|bash|zsh|ksh|fish|py|pl|rb|js|php|mk)$", d.text) or "." not in os.path.basename(d.text))
                for d in dests
            ):
                continue
            for pid, stage in c.pipes:
                for s, f in self._pipeline_stages(cur, pid):
                    if s < stage and f.name in ("echo", "printf", "cat") and self._builds_text(f):
                        return True
            if self._builds_text(c):  # the writer holds the text itself: `tee s.sh <<< "$x"`, `cat > s.sh <<EOF … $x … EOF`
                return True
        return False

    @staticmethod
    def _pipeline_stages(p: _Parsed, pid: int) -> list[tuple[int, shell.Call]]:
        return [(stage, c) for c in p.calls for i, stage in c.pipes if i == pid]

    @staticmethod
    def _builds_text(f: shell.Call) -> bool:
        """`echo` / `printf` / `cat` whose text the line builds: an expansion or a brace in an argument, a `%` format of `printf`, a
        heredoc or a here-string with an expansion."""
        if any(w.kinds & {"param", "cmd", "proc", "arith", "brace"} for w in f.argv[1:]):
            return True
        if any(
            (r.heredoc is not None and (r.heredoc.subst or r.heredoc.names))
            or (r.op == "<<<" and r.target is not None and r.target.kinds & {"param", "cmd", "proc", "arith", "brace"})
            for r in f.redirects
        ):
            return True
        return f.name == "printf" and any("%" in w.text for w in f.argv[1:2])

    def _script_stages(self, tokens):
        stages, writes, unsafe = super()._script_stages(tokens)
        cur = next((p for p in self._cache.values() if p.tokens is tokens), None)
        if cur is not None and any(c.origin in ("<(", ">(") for c in cur.calls):
            unsafe = True  # text reaches a process substitution
        return stages, writes, unsafe

    def _invocations(self, command: str, names: set[str], depth: int = 0) -> list[list[str] | None]:
        """Where the command RUNS one of `names` (see Gate._invocations): the argv from the name on, or None where the
        arguments are unknown — a substitution, `-c`, eval, xargs, find -exec, a variable holding the name."""
        p = self._lookup(command)
        if p is None:
            return [None]

        def is_name(t: str) -> bool:
            return Path(t).name in names

        mentioned = any(
            n in t
            for c in p.calls
            for t in [
                *(str(x) for w in c.argv for x in self._word_tokens(w, c, self._index.get(id(c), 0), c.origin)),
                *(a.value.text for a in c.assigns if a.value),
                *(x.text for a in c.assigns for x in a.array),
                *(r.target.text for r in c.redirects if r.target),
            ]
            for n in names
        )
        if not mentioned:
            return []
        dynamic = any(w.expands for c in p.calls for w in c.argv)
        found: list[list[str] | None] = []
        for c in p.calls:
            if dynamic and any(
                any(is_name(x) for w in ([a.value] if a.value else []) + list(a.array) for x in w.text.split())
                for a in c.assigns
            ):
                found.append(None)
            if not c.argv:
                continue
            use = self._index.get(id(c), 0)
            texts = [str(t) for w in c.argv for t in self._word_tokens(w, c, use, c.origin)]  # what the shell runs
            if not texts:
                continue
            nested = c.origin in NESTED_UNKNOWN
            cmd = Path(texts[0]).name  # `$HOME/bin/tool`: the literal base name is what the old gate matched too
            if cmd in names:
                found.append(None if nested else texts)
                continue
            if cmd not in LAUNCHERS:
                continue
            rest = texts[1:]
            if cmd in SHELLS or cmd == "eval":
                if any(is_name(t) for t in rest):
                    found.append(None)
                continue
            j = next((i for i, t in enumerate(rest) if is_name(t)), None)
            if j is not None:
                found.append(rest[j:] if cmd in DIRECT_LAUNCHERS and not nested else None)
        return found
