"""Shell command parser for the Bash gate (PROTOTYPE — not wired into gate.py).

`parse(command, cwd=...)` returns every simple command of a Bash command line — also those nested in `$( )`, backticks,
`<( )`, `( )`, `{ }`, loops, `if`, `case`, functions and the script of `bash -c '…'` / `eval '…'` — with the words split
the way the shell splits them (quoting kept), redirections and heredocs separated from the arguments, and the set of
directories each command may run in. The grammar comes from `shfmt --to-json` (mvdan/sh, `-ln bash`): the command goes
to its standard input, nothing is evaluated or expanded. Anything the parser cannot be sure about raises `ParseError`
(no binary, a syntax error, a timeout, a node type this module does not know) — the gate is expected to deny then.

Facts a regex tokenizer has to guess are structural here: which text is a quoted word and which a glob, where a
heredoc body is, that `2>/dev/null` is a redirection and not an operand, that `cd` in a subshell or a pipeline stage does
not leak, that `a || cd x` may skip the cd.
"""

from __future__ import annotations

import errno
import json
import os
import re
import hashlib
import itertools
import platform
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

DIALECTS = ("bash", "zsh")  # the grammar shfmt is asked for (`-ln`); the agent's Bash tool may run either shell
DEFAULT_DIALECT = "bash"
SHFMT_TIMEOUT = 5.0  # seconds; a pathological input must not hang the hook (the shadow mode sets it lower, see shadow.py)
ABLATE: set[str] = set()  # features switched OFF to find the CAUSE of a difference (shadow.classify_cause); empty in use
CD_LIMIT = 64  # directories a `cd PATTERN` is followed into — the same as `gate.CD_MATCHES` (a test keeps them equal)
CD_OVERFLOW = False  # a `cd PATTERN` named more than CD_LIMIT directories (see `_Walker.expand_dirs`): the gate denies the line
MAX_DEPTH = 4  # nesting of `bash -c '…'` / `eval` scripts that is parsed
MAX_BYTES = 256 * 1024  # larger commands are refused (fail closed) instead of being parsed
MAX_CALL_DEPTH = 4  # functions calling functions
MAX_LOOP_NESTING = 6  # loops inside loops: each level walks its body twice, so the time is 2**depth

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "mksh", "ash", "fish"}
# interpreters that read a program from stdin when called without a script (or with `-`)
SHELLS_NAMED = ("bash", "sh", "zsh", "dash", "ksh", "fish")
INTERPRETERS = {"python", "python3", "node", "nodejs", "perl", "ruby", "php", "lua", "deno", "bun"}
CODE_FLAGS = {"-c", "-m", "-e", "-E", "-p", "-r", "--eval", "--command", "--print", "--exec"}
# `noglob`, `nocorrect` and `-` are the zsh precommand modifiers: they run the next word as the command (`noglob eval '…'` evals)
WRAPPERS = {
    "env", "sudo", "doas", "nice", "nohup", "exec", "command", "builtin", "time", "setsid", "stdbuf", "timeout",
    "noglob", "nocorrect", "-",
}
WRAPPER_VALUE_OPTIONS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-R", "-T", "-U"},
    "doas": {"-u", "-C"},
    "nice": {"-n"},
    "env": {"-u", "-C", "-S"},
    "stdbuf": {"-i", "-o", "-e"},
    "timeout": {"-s", "-k"},
}


# the kinds of a ParseError (a fixed list: the shadow mode counts them, so a kind is never built from the command or from a
# message). A kind may carry one suffix after a colon, from a closed list too: the dialect of a `syntax-error`, the shfmt
# node type of an `unsupported-word-part` / `unsupported-command-type` (a node type names a grammar element, not the command).
PARSE_KINDS = (
    "syntax-error", "too-long", "shfmt-timeout", "cannot-run-shfmt", "shfmt-missing", "memfd", "unknown-dialect",
    "invalid-json", "unexpected-output", "empty-parse", "unexpected-tree", "unsupported-word-part",
    "unsupported-command-type", "too-deep", "recursive-function", "walk-error", "nul-byte", "other",
)
WORD_PART_TYPES = (
    "Lit", "SglQuoted", "DblQuoted", "ParamExp", "CmdSubst", "ArithmExp", "ProcSubst", "ExtGlob", "BraceExp",
)
COMMAND_TYPES = (
    "CallExpr", "IfClause", "WhileClause", "ForClause", "CaseClause", "Block", "Subshell", "BinaryCmd", "FuncDecl",
    "ArithmCmd", "TestClause", "DeclClause", "LetClause", "TimeClause", "CoprocClause", "TestDecl",
)


def _kind_label(kind: str, sub: str | None = None) -> str:
    """`kind` or `kind:sub` — only when both are on the fixed lists (`sub` is checked against the list of its kind)."""
    allowed = {
        "syntax-error": DIALECTS, "unsupported-word-part": WORD_PART_TYPES, "unsupported-command-type": COMMAND_TYPES,
    }
    if kind not in PARSE_KINDS:
        return "other"
    if sub is None:
        return kind
    return f"{kind}:{sub}" if sub in allowed.get(kind, ()) else f"{kind}:other" if kind in allowed else kind


class ParseError(Exception):
    """The command could not be parsed with certainty — the caller must treat it as unknown (deny).

    `kind` is a fixed label (`PARSE_KINDS`, optionally `kind:sub` — see `_kind_label`), never derived from the message."""

    def __init__(self, message: str = "", kind: str = "other", sub: str | None = None):
        super().__init__(message)
        self.kind = _kind_label(kind, sub)


class ShfmtMissing(ParseError):
    """No `shfmt` binary with a pinned checksum (bundled as bin/shfmt-<os>-<arch>; nothing else is trusted)."""

    def __init__(self, message: str = ""):
        super().__init__(message, "shfmt-missing")


@dataclass(frozen=True)
class Word:
    text: str  # the shell's view of the literal parts; an expansion is kept as a placeholder (`$x`, `${x}`, `$(…)`)
    quoting: str  # none | single | double | mixed
    expands: bool  # the value is not known statically: $var, ${}, $(), ``, $(( )), <( ), glob, ~, brace, extglob
    kinds: frozenset[str] = frozenset()  # param cmd arith proc glob tilde brace extglob
    quote: str = ""  # `'` or `"` when the word is ONE quoted fragment (alone or after `--option=`): never globbed or brace-expanded
    # the pieces of the word as the TREE has them (never re-read from `text`): ("lit", text, quoted) | ("var", name, quoted)
    # for a plain `$x` / `${x}` | ("opaque", text, names) for any other expansion (names = the variables it reads)
    segs: tuple = ()

    @property
    def static(self) -> bool:
        return not self.expands


@dataclass(frozen=True)
class Heredoc:
    body: str  # without the delimiter line; `<<-` has leading tabs removed; expansions are placeholders when unquoted
    delimiter: str
    quoted: bool  # `<<'EOF'`, `<<"EOF"`, `<<\EOF`: the shell expands nothing in the body
    names: tuple = ()  # variables an unquoted body reads (`${x}` in `body`)
    subst: bool = False  # an unquoted body holds a command substitution


@dataclass(frozen=True)
class Redirect:
    op: str  # > >> < <> >& <& &> &>> >| <<  <<-  <<<
    target: Word | None  # file / descriptor / here-string; None for a heredoc
    heredoc: Heredoc | None = None
    fd: str | None = None  # `2` in `2>file`, `{fd}` in `{fd}>file`
    inherited: bool = False  # the redirection belongs to an enclosing `{ …; } > f`, `while …; done < f`, function


@dataclass(frozen=True)
class Assign:
    name: str
    value: Word | None  # None for `a=(…)` arrays and a bare `name`
    array: tuple[Word, ...] = ()
    append: bool = False
    elements: tuple[Word, ...] = ()  # the VALUES of `a=(x y)` / `a+=(…)` / `a[k]=v` (the subscripts are in `array`)
    is_array: bool = False  # `a=(…)`, `a+=(…)`, `a[k]=v`


@dataclass
class Call:
    argv: list[Word]  # empty for `x=1`, `> file`
    redirects: list[Redirect]
    cwds: frozenset[str]  # directories the command may run in (lexical, no symlink resolution)
    in_subshell: bool  # runs in a forked shell: ( ), $( ), <( ), a pipeline stage, `&` — its cd/assignments do not leak
    substitutions: list[Call] = field(default_factory=list)  # DIRECT $( ) / ` ` / <( ) / >( ) inside this command
    pipe_to_shell: bool = False  # its output (or heredoc) is piped into an interpreter that executes it
    assigns: list[Assign] = field(default_factory=list)  # `FOO=1 cmd`
    cwd_known: bool = (
        True  # False: a non-literal `cd`/`pushd` came before — cwds holds the session directory as a guess
    )
    origin: str = "top"  # top | $( | ` | <( | >( | -c | eval | function
    stdin_interpreter: str = (
        ""  # shell/python/node… reading its program from stdin (`bash`, `python3 -`, `source /dev/stdin`)
    )
    piped_in: bool = False  # stdin comes from a pipe
    piped_stderr: bool = False  # ... from `|&`: the previous stage's stderr comes with it
    declared: bool = False  # emitted where a function is DECLARED (its calls are judged again where it is called)
    positional: tuple | None = None  # `$1 $2 …` of the function whose body this is (static arguments of the call), else None
    loop_var: str = ""  # the variable of a `for` / `select` pseudo-call
    pipes_out: bool = False  # its stage feeds a later stage of the pipeline (every command of a `{ a; b; } | c` stage does)
    opaque_code: bool = False  # `bash -c "$x"` / `eval $x`: code the parser cannot see
    background: bool = False
    pipes: tuple = ()  # (pipeline id, stage) of every pipeline whose stage this call is in, inner first: who feeds whom
    var_head: tuple = ()  # (name, value) when the command word `$name` was taken for the plain program `value` (`PW=… ; $PW eval "js"`)
    eval_as_argument: int = 0  # words `eval` that are arguments of a plain program (`playwright-cli eval "js"`): data, not code

    @property
    def name(self) -> str:
        """Basename of the command word when it is static (`/usr/bin/cat` → cat), else ''."""
        return os.path.basename(self.argv[0].text) if self.argv and self.argv[0].static else ""


# ------------------------------------------------------------------------------------------------ running shfmt


# The parser is part of the gate: a program that answers `{"Type":"File"}` to everything would make the gate allow it
# all. So the binary that runs must be exactly one this module knows — by the SHA-256 of its bytes, checked for every
# run (the bytes that are checked are the bytes that run: on Linux they go through a memfd).
# Source of the sums: the `digest` field of the assets of the GitHub release mvdan/sh v3.14.1
# (`gh api repos/mvdan/sh/releases/tags/v3.14.1`), the release's own checksum for each uploaded file. Nothing downloaded.
SHFMT_VERSION = "3.14.1"
SHFMT_PINS = {
    ("linux", "amd64"): "76e77641faa025814b77f153b29796b8e6fa2fca03e0c76a691608b86c7ea7bf",
    ("linux", "arm64"): "5f2db09dae91fca848f7adbdd014632e921a383863a2ad7e0450ad3aba0c6489",
    ("darwin", "amd64"): "d33eee0da0f92835b3562e9767a05cee7e4eaeef47daa03bfd09da17b4b590a6",
    ("darwin", "arm64"): "b7c872db63553ccffc7253aba3ed7d4885a27d83f1ba567b1138c6315a5847e5",
}
PLUGIN_ROOT = Path(__file__).resolve().parents[2]


def _platform() -> tuple[str, str]:
    system = {"linux": "linux", "darwin": "darwin"}.get(sys.platform, sys.platform)
    machine = platform.machine().lower()
    return system, {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, machine)


def _shfmt_candidates() -> list[str]:
    """Where the pinned binary is: the plugin's own file `bin/shfmt-<os>-<arch>` (v3.14.1 from the mvdan/sh release, BSD-3, see
    bin/shfmt-LICENSE). Nowhere else — not PATH, not the user's install (the agent can put a program there)."""
    system, arch = _platform()
    return [str(PLUGIN_ROOT / "bin" / f"shfmt-{system}-{arch}")]


def _shfmt_binary() -> tuple[str, bytes]:
    """(path, bytes) of the first candidate whose SHA-256 is the pin of this platform; ShfmtMissing otherwise."""
    pin = SHFMT_PINS.get(_platform())
    if pin is None:
        raise ShfmtMissing(f"no pinned shfmt for {_platform()}")
    wrong = []
    for candidate in _shfmt_candidates():
        try:
            data = Path(candidate).read_bytes()
        except OSError:
            continue
        if hashlib.sha256(data).hexdigest() == pin:
            return candidate, data
        wrong.append(candidate)
    raise ShfmtMissing("shfmt with the pinned checksum not found" + (" (a file with another checksum exists)" if wrong else ""))


def _sealed_memfd(data: bytes) -> int:
    """A memfd that holds exactly `data` and can no longer be written, grown or shrunk (nor can the seals change)."""
    import fcntl

    try:  # MFD_EXEC (0x10): with `vm.memfd_noexec` set the kernel wants it said; an older kernel answers EINVAL — ask without it
        fd = os.memfd_create("shfmt", os.MFD_ALLOW_SEALING | 0x10)
    except OSError as e:
        if e.errno != errno.EINVAL:
            raise
        fd = os.memfd_create("shfmt", os.MFD_ALLOW_SEALING)
    try:
        os.write(fd, data)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
    except OSError:
        os.close(fd)
        raise
    return fd


def _run_shfmt(command: bytes, dialect: str) -> subprocess.CompletedProcess:
    """Runs the checked bytes. On Linux they are copied into a sealed memfd and THAT is executed: nothing on disk can
    change what runs after the check. If that is impossible (no memfd, not executable there, no sealing) the answer is
    ParseError — there is no fallback to running the file: it could have changed since it was hashed. Without memfd_create
    (macOS) the file is run after the check: a window between the hash and the exec in which someone who can write the
    file (the same user — the agent) swaps it; then the swapped program answers for the gate. Nothing closes that on
    macOS without a signed/immutable binary in the plugin."""
    path, data = _shfmt_binary()
    args = ["-ln", dialect, "--to-json"]
    env = {"PATH": "/usr/bin:/bin"}
    if hasattr(os, "memfd_create"):
        try:
            fd = _sealed_memfd(data)
        except (OSError, AttributeError) as e:
            raise ParseError(f"cannot seal the verified shfmt in memory: {e}", "memfd") from e
        try:
            return subprocess.run(
                [f"/proc/self/fd/{fd}", *args], input=command, capture_output=True, timeout=SHFMT_TIMEOUT,
                check=False, cwd="/", env=env, pass_fds=(fd,),
            )
        finally:
            os.close(fd)
    return subprocess.run(
        [path, *args], input=command, capture_output=True, timeout=SHFMT_TIMEOUT, check=False, cwd="/", env=env
    )


def ast(command: str, dialect: str = DEFAULT_DIALECT) -> dict:
    """The raw shfmt JSON syntax tree of the command (stdin only, no files, working directory `/`)."""
    if dialect not in DIALECTS:
        raise ParseError(f"unknown dialect {dialect!r}", "unknown-dialect")
    if len(command.encode("utf-8", "replace")) > MAX_BYTES:
        raise ParseError("command too long", "too-long")
    try:
        done = _run_shfmt(command.encode("utf-8", "surrogateescape"), dialect)
    except subprocess.TimeoutExpired as e:
        raise ParseError("shfmt timed out", "shfmt-timeout") from e
    except OSError as e:
        raise ParseError(f"cannot run shfmt: {e.strerror}", "cannot-run-shfmt") from e
    if done.returncode != 0:
        message = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ParseError("syntax error: " + (message[0][:200] if message else f"shfmt exit {done.returncode}"), "syntax-error", dialect)
    try:
        tree = json.loads(done.stdout)
    except ValueError as e:
        raise ParseError("shfmt returned invalid JSON", "invalid-json") from e
    if not isinstance(tree, dict) or tree.get("Type") != "File":
        raise ParseError("unexpected shfmt output", "unexpected-output")
    if not tree.get("Stmts") and any(line.strip() and not line.lstrip().startswith("#") for line in command.splitlines()):
        raise ParseError("shfmt found no command in a line that is not a comment", "empty-parse")  # a parser that says "nothing" is lying
    return tree


# ------------------------------------------------------------------------------------------------ words
#
# shfmt writes the JSON of a Go struct with `omitempty`: a field that holds the zero value is NOT in the output. That
# is how the tree says "empty": `''` is {"Type": "SglQuoted"} without "Value", `""` is a DblQuoted without "Parts", an
# empty heredoc has no "Hdoc", `a=` has an Assign without "Value". Each access below is one of two kinds:
#   - a TEXT field (Lit/SglQuoted Value, DblQuoted/Hdoc Parts, Assign Value) — absent means the empty string / list
#     (`_text`, `.get(..., "")`);
#   - a STRUCTURE field (Type of a node, Op and Word of a redirection, X/Y/Op of BinaryCmd, Body of a function, Name of
#     an assignment) — absent means a tree this module does not understand: `_need` raises ParseError (fail closed).


def _need(node: dict, key: str):
    """A structure field: it is always present in a tree this module understands."""
    try:
        return node[key]
    except (KeyError, TypeError) as e:
        raise ParseError(f"unexpected syntax tree: no {key!r}", "unexpected-tree") from e  # never the node: it holds the command


def _text(node: dict, key: str = "Value") -> str:
    """A text field: absent = empty (`omitempty`)."""
    return node.get(key) or ""


def _unescape(raw: str) -> str:
    return re.sub(r"\\(.)", r"\1", raw, flags=re.DOTALL)


def _unescape_dq(raw: str) -> str:
    return re.sub(r'\\([$`"\\])', r"\1", raw)


_ANSI = re.compile(r"\\(x[0-9a-fA-F]{1,2}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|[0-7]{1,3}|c.|.)", re.DOTALL)
_ANSI_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}


def _ansi_c(raw: str) -> str:
    def one(m: re.Match) -> str:
        s = m.group(1)
        if s[0] in "xuU" and len(s) > 1:
            return chr(int(s[1:], 16)) if int(s[1:], 16) < 0x110000 else ""
        if s[0].isdigit():
            return chr(int(s, 8) % 256)
        return _ANSI_SIMPLE.get(s, s[-1])

    return _ANSI.sub(one, raw)


# The old, broad test for "may run code": an `e` or a `+` inside the parentheses, or `(#q`, any separator. A word that does not
# match it is not code (as before). A word that does is refused unless its group is, WHOLE, one of the two forms below — the
# list of what is allowed, not a reader of the zsh grammar (a reader that skips a part hides what follows it).
_QUALIFIER_BROAD = re.compile(r"\((?:#q|[^)]*[e+])")
_QUALIFIER = (
    r"(?:[/.@=p*rwxAIERWXsStNDMTn^,-]|%[bcs]?|L[kKmMgGtTpP]?[+-]?\d+|[mac][smhdwM]?[+-]?\d+|[oO][nNLlamcdz]"
    r"|\[-?\d+(?:,-?\d+)?\]|[ugd]\d+|f[=-]?[0-7]{1,4}|Y\d+)"
)
# a list of qualifiers that only SELECT files: flags, a size or an age with a signed number (`L+1`, `mh-1`), a sort key (`om`), a range
# (`[1,5]`), an owner by number, a mode in octal; no backslash, no quote, no `$`, no `e`, no `+` outside a number
_QUALIFIER_LIST = re.compile(r"\(" + _QUALIFIER + r"+\)")
# a pattern group: letters, digits and `_ . * ? -` around at least one `|` (an unquoted `|` makes zsh read a pattern, not qualifiers:
# `*(e|echo hi|)` runs nothing, checked), the word ending after it or going on with a literal that has no `(`
_QUALIFIER_ALTERNATION = re.compile(r"\([A-Za-z0-9_.*?-]*\|[A-Za-z0-9_.*?|-]*\)[^()\\\"'$`]*")


def _qualifier_code(raw: str, more_parts: bool = False) -> bool:
    """Does this text of a word may hold a glob qualifier that runs code? Only a group that the broad test (`_QUALIFIER_BROAD`)
    suspects is looked at; it passes only when everything from its `(` to the end of the text is a list of selecting qualifiers or a
    pattern group (the two forms above). `e:cmd:`, `+func`, `(#q`, a backslash, a quote or any form not listed is refused."""
    for m in re.finditer(r"(?<!\\)\(", raw):
        # a group whose letters are not in the text: a quote, an escape, a backtick or an expansion can spell the `e` (`*($'\\145':cmd:)`,
        # `x="e:cmd:"; *($x)`), and a group that is still open where this part of the word ends goes on in a quote or an expansion
        head, closed, _ = raw[m.start() :].partition(")")
        if re.search(r"[\\$`'\"]", head) or (not closed and more_parts):
            return True
    for m in re.finditer(r"\(", raw):
        if not _QUALIFIER_BROAD.match(raw, m.start()):
            continue
        group = raw[m.start() :]
        if not (_QUALIFIER_LIST.fullmatch(group) or _QUALIFIER_ALTERNATION.fullmatch(group)):
            return True
    return False


def _has_glob(raw: str) -> bool:
    i, n = 0, len(raw)
    while i < n:
        c = raw[i]
        if c == "\\":
            i += 2
            continue
        if c in "*?":
            return True
        if c == "[" and "]" in raw[i + 1 :]:
            return True
        i += 1
    return False


def _has_brace(raw: str) -> bool:
    """`{a,b}` or `{1..3}` outside escapes: a comma or `..` at the top level of a balanced brace pair."""
    i, n = 0, len(raw)
    while i < n:
        if raw[i] == "\\":
            i += 2
            continue
        if raw[i] == "{":
            depth, j, top = 1, i + 1, ""
            while j < n and depth:
                if raw[j] == "\\":
                    j += 2
                    continue
                if raw[j] == "{":
                    depth += 1
                elif raw[j] == "}":
                    depth -= 1
                elif depth == 1:
                    top += raw[j]
                j += 1
            if not depth and ("," in top or ".." in top):
                return True
        i += 1
    return False


def _lits(node) -> list[str]:
    """Every literal text under a node, in order (a subscript, an arithmetic expression) — substitutions are walked apart."""
    if isinstance(node, dict):
        if node.get("Type") in ("CmdSubst", "ProcSubst"):
            return ["$(…)"]
        out = [node["Value"]] if node.get("Type") == "Lit" and node.get("Value") else []
        for k, v in node.items():
            if k not in ("Pos", "End", "Position"):
                out += _lits(v)
        return out
    if isinstance(node, list):
        return [x for v in node for x in _lits(v)]
    return []


def _param_text(p: dict, kinds: set[str]) -> str:
    """`$x`, `${x}`; with an operand (`${x:-Sensitive/a.csv}`, `${x/a/b}`) the operand stays in the text — it is what the
    shell substitutes, and a path in it must stay visible to the gate. An unquoted operand with a glob is globbed."""
    name = _text(p.get("Param") or {})
    kinds.add("$" + name)  # the variable this expansion reads: `kinds` carries "$name" (the adapter resolves it)
    inner = name
    if p.get("NestedParam"):  # zsh `${${(e)x}}`, `${(e)${y}}`: the nested expansion is the name
        inner = _expansion_text(p["NestedParam"], kinds)
    exp, repl = p.get("Exp") or {}, p.get("Repl") or {}
    for prefix, operand in ((_text(exp, "Op"), exp.get("Word")), ("/", repl.get("Orig")), ("/", repl.get("With"))):
        if operand is not None:
            w = _word(operand)
            kinds |= w.kinds - {"param"}
            inner += prefix + w.text
    if p.get("Slice"):  # `${x:1:2}`: the offset and the length
        inner += ":" + "".join(_lits(p["Slice"]))
    if p.get("Index") is not None:  # `${a[@]}`, `${a[$i]}`: the subscript is part of what the word names
        inner += "[" + "".join(_lits(p["Index"])) + "]"
    return "${" + inner + "}"


def _find_subst(node):
    """CmdSubst / ProcSubst nodes anywhere under the node (not inside another one): [(type, node)]."""
    found = []
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            if n.get("Type") in ("CmdSubst", "ProcSubst"):
                found.append(n)
            else:
                stack.extend(n.values())
        elif isinstance(n, list):
            stack.extend(n)
    found.reverse()
    return found


_SRC: bytes | None = None  # the text the tree being walked was made from (set around each walk)


def _slice(node: dict) -> str | None:
    """The text of an expansion exactly as written (`$USER`, `${USER/*/P}`, `$(echo P)`): what the old tokenizer saw."""
    if _SRC is None:
        return None
    try:
        return _SRC[node["Pos"]["Offset"] : node["End"]["Offset"]].decode("utf-8", "replace")
    except (KeyError, TypeError):
        return None


_OTHER_PARAM_KEYS = {"Flags", "GlobSubst", "Modifiers", "NestedParam", "Length", "Excl", "Names", "Width"}


def _lit_text(node) -> str | None:
    """The text of a word / expression made of literals only (no expansion), else None."""
    if node is None:
        return None
    w = _word(node) if isinstance(node, dict) and "Parts" in node else None
    if w is not None:
        return w.text if all(g[0] == "lit" for g in w.segs) else None
    lits = _lits(node)
    return "".join(lits) if lits and "$(…)" not in lits else None


def _param_spec(p: dict):
    """What `${x OP …}` does, when the operands are literal: ("sub", pat, rep, all, anchor) | ("cut", "#"|"##"|"%"|"%%", pat) |
    ("default", ":-"|"-"|":+"|"+", word) | ("slice", off, len); None when it is anything else."""
    exp, repl, sl = p.get("Exp") or {}, p.get("Repl") or {}, p.get("Slice")
    if repl:
        pat, rep = _lit_text(repl.get("Orig")), _lit_text(repl.get("With")) if repl.get("With") is not None else ""
        if pat is None or rep is None:
            return None
        return ("sub", pat, rep, bool(repl.get("All")), "")
    if sl:
        off = _lit_text(sl.get("Offset"))
        ln = _lit_text(sl.get("Length")) if sl.get("Length") is not None else None
        if off is None or not re.fullmatch(r"\d+", off) or (ln is not None and not re.fullmatch(r"\d+", ln)):
            return None
        return ("slice", int(off), None if ln is None else int(ln))
    op = exp.get("Op")
    word = _lit_text(exp.get("Word")) if exp.get("Word") is not None else ""
    if op in ("#", "##", "%", "%%") and word is not None:
        return ("cut", op, word)
    if op in (":-", "-", ":+", "+") and word is not None:
        return ("default", op, word)
    return None


def _apply_spec(spec, value: str) -> str | None:
    """The value after the operator, when the result is the same in bash and zsh; None when it is not certain."""
    if spec is None:
        return None
    glob = _GLOB_CHARS
    kind = spec[0]
    if kind == "sub":
        _, pat, rep, every, _ = spec
        if not pat or glob.search(pat) or "\\" in pat or glob.search(rep):
            return None
        return value.replace(pat, rep) if every else value.replace(pat, rep, 1)
    if kind == "slice":
        _, off, ln = spec
        return value[off:] if ln is None else value[off : off + ln]
    if kind == "cut":
        _, op, pat = spec
        if glob.search(pat) or "\\" in pat:
            return None
        if op.startswith("#"):
            return value[len(pat) :] if pat and value.startswith(pat) else value
        return value[: len(value) - len(pat)] if pat and value.endswith(pat) else value
    if kind == "default":
        _, op, word = spec
        if op in (":-", "-"):
            return value if (value != "" or op == "-") else word
        return word if (value != "" or op == "+") else ""
    return None


_PLAIN_PARAM_KEYS = {"Type", "Short", "Param", "Pos", "End", "Dollar", "Rbrace", "Position", "ValuePos", "ValueEnd"}


def _is_plain_pwd(p: dict) -> bool:
    """`$(pwd)` / `` `pwd` ``: one command `pwd` with no argument, no redirection, no assignment, nothing around it."""
    stmts = p.get("Stmts") or []
    if len(stmts) != 1 or p.get("Last") or stmts[0].get("Negated") or stmts[0].get("Background") or stmts[0].get("Redirs"):
        return False
    cmd = stmts[0].get("Cmd") or {}
    args = cmd.get("Args") or []
    return (
        cmd.get("Type") == "CallExpr" and not cmd.get("Assigns") and len(args) == 1
        and [(x.get("Type"), x.get("Value")) for x in args[0].get("Parts") or []] == [("Lit", "pwd")]
    )


def _expansion_seg(p: dict, kinds: set[str], quoted: bool) -> tuple[str, tuple]:
    """(text, seg) of one expansion part of a word; `kinds` gets what it reads."""
    if _need(p, "Type") == "CmdSubst" and _is_plain_pwd(p):
        # `$(pwd)` is the directory the command runs in, the same value as `$PWD` — unless the line redefines `pwd` or `PWD`
        # (the gate refuses a word of this kind then: `substituted-operand`)
        kinds.update({"param", "pwdsub"})
        text = _slice(p) or "$(pwd)"
        return text, ("var", "PWD", quoted, text)
    if _need(p, "Type") == "ParamExp" and p.keys() <= _PLAIN_PARAM_KEYS:
        name = _text(p.get("Param") or {})
        text = _expansion_text(p, kinds)
        return text, ("var", name, quoted, text)
    if _need(p, "Type") == "ParamExp" and "GlobSubst" in p and p.keys() <= _PLAIN_PARAM_KEYS | {"GlobSubst"}:
        name = _text(p.get("Param") or {})
        return _expansion_text(p, kinds), ("var", name, quoted, _slice(p) or "${~" + name + "}", "~")  # zsh `${~x}`: globbed
    if _need(p, "Type") == "ParamExp" and not (p.keys() & _OTHER_PARAM_KEYS):
        name = _text(p.get("Param") or {})
        text = _expansion_text(p, kinds)
        if p.get("Index") is not None and p.keys() <= _PLAIN_PARAM_KEYS | {"Index"}:
            return text, ("arr", name, quoted, text)  # `${a[@]}`, `${a[0]}`: any element, the index is not trusted (zsh counts from 1)
        if p.get("Index") is None:
            return text, ("op", name, quoted, text, _param_spec(p))  # `${x/a/b}`, `${x:2}`, `${x%/}`, `${x:-d}`
    own: set[str] = set()
    text = _expansion_text(p, own)
    kinds |= own
    return text, ("opaque", text, tuple(sorted(k[1:] for k in own if k.startswith("$"))))


def _word(node: dict) -> Word:
    texts: list[str] = []
    segs: list[tuple] = []
    kinds: set[str] = set()
    quoting: set[str] = set()
    for i, p in enumerate(node.get("Parts") or []):
        t = _need(p, "Type")
        if t == "Lit":
            raw = _text(p)
            quoting.add("none")
            texts.append(_unescape(raw))
            segs.append(("lit", texts[-1], False))
            if re.search(r"(?<!\\)\(", raw):  # an unescaped `(` inside a word (`\(` is a literal paren: `find \( -name x \)`)
                # zsh only: a glob qualifier `*(.)` / `*(e:code:)` / `*(+func)` is kept by shfmt as plain text, it has no
                # node. Whether it runs code is never read from its separators: any `e`, any `+`, any `#q` inside counts
                kinds.add("zsh")
                if _qualifier_code(raw, i < len(node.get("Parts") or []) - 1):
                    kinds.add("zsh-code")
            if _has_glob(raw):
                kinds.add("glob")
            if _has_brace(raw):
                kinds.add("brace")
            if i == 0 and raw.startswith("~"):
                kinds.add("tilde")
        elif t == "SglQuoted":
            quoting.add("single")
            texts.append(_ansi_c(_text(p)) if p.get("Dollar") else _text(p))
            segs.append(("lit", texts[-1], True))
        elif t == "DblQuoted":
            quoting.add("double")
            for q in p.get("Parts") or []:
                if _need(q, "Type") == "Lit":
                    texts.append(_unescape_dq(_text(q)))
                    segs.append(("lit", texts[-1], True))
                else:
                    text, seg = _expansion_seg(q, kinds, True)
                    texts.append(text)
                    segs.append(seg)
        else:
            text, seg = _expansion_seg(p, kinds, False)
            texts.append(text)
            segs.append(seg)
    if not quoting:
        label = "none"
    elif len(quoting) == 1:
        label = next(iter(quoting))
    else:
        label = "mixed"
    parts = node.get("Parts") or []
    quote = ""
    if parts and (len(parts) == 1 or (len(parts) == 2 and parts[0]["Type"] == "Lit" and re.fullmatch(r"--[\w-]+=", _text(parts[0])))):
        last = parts[-1]
        if last["Type"] == "DblQuoted":
            quote = '"'
        elif last["Type"] == "SglQuoted" and not last.get("Dollar"):
            quote = "'"
    return Word("".join(texts), label, bool(kinds), frozenset(kinds), quote, tuple(segs))


def _expansion_text(p: dict, kinds: set[str]) -> str:
    t = _need(p, "Type")
    if t == "ParamExp":
        kinds.add("param")
        if p.keys() & {"Flags", "GlobSubst", "Modifiers", "NestedParam"}:  # zsh `${(e)x}`, `${~x}`, `${x:a}`, `${${…}}`
            kinds.add("zsh")
            if set(_text(p.get("Flags") or {})) & set("e%"):
                kinds.add("zsh-code")  # `(e)` evaluates `$(…)` and `$x` in the value (works without any setopt); `(%)` prompt escapes
        exp = p.get("Exp") or {}
        if exp.get("Op") == "@" and exp.get("Word") and _word(exp["Word"]).text == "P":
            kinds.update({"cmd", "exec"})  # bash `${x@P}`: prompt expansion runs `$(…)` found in the value
        built = _param_text(p, kinds)  # (also records what the expansion and its operands read)
        return _slice(p) or built
    if t == "CmdSubst":
        kinds.add("cmd")
        return _slice(p) or "$(…)"
    if t == "ArithmExp":
        kinds.add("arith")
        if _find_subst(p):
            kinds.add("cmd")
        return _slice(p) or "$((" + "".join(_lits(p)) + "))"  # the operands stay in the word (a subscript may name a file)
    if t == "ProcSubst":
        kinds.add("proc")
        return _slice(p) or p.get("Op", "<(") + "…)"
    if t == "ExtGlob":
        kinds.add("extglob")
        kinds.add("zsh")  # zsh reads `(…)` after a pattern as a glob qualifier; the tree has no node for what is inside
        if _qualifier_code("(" + _text(p.get("Pattern") or {}) + ")"):
            kinds.add("zsh-code")
        return _text(p, "Op") + _text(p.get("Pattern") or {}) + ")"
    raise ParseError(f"unsupported word part {t}", "unsupported-word-part", t)


def _heredoc(redir: dict) -> Heredoc:
    delim_node = _need(redir, "Word")
    quoted = any(_need(p, "Type") != "Lit" or "\\" in _text(p) for p in _need(delim_node, "Parts"))
    delimiter = _word(delim_node).text
    pieces: list[str] = []
    kinds: set[str] = set()
    for p in (redir.get("Hdoc") or {}).get("Parts") or []:  # no "Hdoc" / "Parts": an empty body
        if _need(p, "Type") == "Lit":
            pieces.append(_text(p) if quoted else re.sub(r"\\([$`\\])", r"\1", _text(p)))
        else:
            pieces.append(_expansion_text(p, kinds))
    body = "".join(pieces)
    if _need(redir, "Op") == "<<-":
        body = re.sub(r"(?m)^\t+", "", body)
    return Heredoc(body, delimiter, quoted, tuple(sorted(k[1:] for k in kinds if k.startswith("$"))), bool({"cmd", "proc"} & kinds))


def _redirect(r: dict, inherited: bool = False) -> Redirect:
    op = _need(r, "Op")
    fd = _text(r.get("N") or {}) or None
    if op in ("<<", "<<-"):
        return Redirect(op, None, _heredoc(r), fd, inherited)
    return Redirect(op, _word(_need(r, "Word")), None, fd, inherited)


# ------------------------------------------------------------------------------------------------ variables
#
# A variable has a known value only when the ONE assignment the line holds is a fully static word (quotes may be in it:
# the value is what the shell makes of it). Anything else that may assign — `declare -n`, `read`, `mapfile`, `printf -v`,
# `getopts`, `${x:=…}`, a second assignment, an assignment from another variable or from a substitution, a prefix
# assignment `x=1 cmd` — makes the value unknown. A `for` / `select` variable takes each of its static items: a SET.

DECLARATIONS = {"declare", "typeset", "local", "readonly", "export"}
CODE_ARRAYS = {"functions", "aliases", "galiases", "saliases"}  # zsh: assigning to an element defines code
# builtins that assign to the variables named in their arguments: every identifier among the arguments is unknown after
ASSIGNING = {"read", "mapfile", "readarray", "getopts", "unset", "coproc"}


class _Plain(str):
    """An element whose glob characters were QUOTED where it was written (`a=('../S*')`): a name, until bash expands it
    unquoted; an element written with an unquoted glob (`a=(../S*)`) is the pattern (the shell searched the disk)."""


@dataclass
class VarModel:
    sites: dict  # name -> [(call index, op, payload)]; op: set | append | elem | loop | dynamic
    unknown: set
    env: dict  # the environment the line may rely on, said explicitly
    dialect: str = DEFAULT_DIALECT
    depth: int = 0

    def elements(self, words, use: int, origin: str, positional, pwd, partial: bool = False) -> list[str] | None:
        """The values of a list of words (an array literal, the items of a `for`): each word's variants, flattened. A glob
        outside quotes stays the text of the pattern (it is judged as the search it is). None when a word is not certain."""
        if self.depth > 6:
            return None
        self.depth += 1
        try:
            out: list[str] = []
            for w in words:
                variants, unresolved, _ = subst_word(
                    w, lambda n: self.value(n, use, origin, positional, pwd), self.dialect
                )
                if unresolved:
                    if partial:
                        continue  # a SUPERSET: what is known stays, what is not is left out (the written text stays too)
                    return None
                quoted_glob = any(g[0] == "lit" and g[2] and _GLOB_CHARS.search(g[1]) for g in w.segs) and not any(
                    g[0] == "lit" and not g[2] and _GLOB_CHARS.search(g[1]) for g in w.segs
                )
                for v in variants:
                    out += [_Plain(t) if quoted_glob else t for t in v]
            return out
        finally:
            self.depth -= 1

    def value(self, name: str, use: int, origin: str = "top", positional=None, pwd=None):
        """("static", text) | ("set", [texts]) | ("list", [texts]) (`$@`) | ("unknown", None). An array or a `for` variable
        is a SET: every element is a possible value (the index of `${a[1]}` is not trusted)."""
        if "known-value-resolution" in ABLATE:
            return "unknown", None
        if name.isdigit() and name != "0":
            if positional is None:
                return "unknown", None
            n = int(name)
            return "static", (positional[n - 1] if n <= len(positional) else "")
        if name in ("@", "*"):
            return ("list", list(positional)) if positional is not None else ("unknown", None)
        if name == "#":
            return ("static", str(len(positional))) if positional is not None else ("unknown", None)
        found = self.sites.get(name)
        if found and any(payload and payload[1] for _, _, payload in found):
            # an ARRAY (or a `for` variable): every element ever put into it is a possible value of ANY use of the name —
            # whatever the order, whatever else is dynamic or unknown about it (`declare a; a+=(…)`, `unset a; …`, in a
            # function or a loop). The written text stays a candidate too (see `subst_word`): never only one of them.
            items: list[str] = []
            for _, _, payload in found:
                if payload:
                    items += self.elements(payload[0], use, origin, positional, pwd, partial=True) or []
            return "aset", list(dict.fromkeys(items))
        if name in self.unknown:
            return "unknown", None
        if found:
            mine = [x for x in found if x[0] < use or origin == "function"]
            if not mine or any(op == "dynamic" for _, op, _ in found) or len(mine) != len(found):
                return "unknown", None
            first = mine[0][1]
            if first not in ("set", "loop") or any(op not in ("append", "elem") for _, op, _ in mine[1:]):
                return "unknown", None  # one base assignment, then only `+=` / `a[k]=v`
            scalar: str | None = None
            items: list[str] = []
            is_array = False
            for _, op, (words, array) in mine:
                got = self.elements(words, use, origin, positional, pwd)
                if got is None:
                    return "unknown", None
                if op == "loop":
                    items, is_array = list(got), True
                elif op == "set":
                    if array:
                        items, is_array, scalar = list(got), True, None
                    else:
                        if len(got) != 1:
                            return "unknown", None
                        scalar, is_array, items = got[0], False, []
                elif array:  # `a+=(…)` / `a[k]=v`
                    if not is_array and scalar is not None:
                        items, is_array = [scalar], True
                    items += got
                else:  # `x+=text`
                    if len(got) != 1:
                        return "unknown", None
                    if is_array:
                        items.append(got[0])
                    else:
                        scalar = (scalar or "") + got[0]
            if is_array:
                return "set", list(dict.fromkeys(items))
            return "static", scalar if scalar is not None else ""
        if name == "PWD" and pwd is not None:
            if isinstance(pwd, str):
                return "static", pwd
            return ("static", pwd[0]) if len(pwd) == 1 else ("set", list(pwd))
        if name in self.env:
            return "static", self.env[name]
        return "unknown", None


def build_model(calls: list, assigned_in_expansions=(), session: str = "/", dialect: str = DEFAULT_DIALECT) -> VarModel:
    sites: dict[str, list] = {}
    unknown: set[str] = set(assigned_in_expansions)
    for i, c in enumerate(calls):
        persistent = not c.argv or c.name in DECLARATIONS  # `x=1` alone / `declare x=1`; `x=1 cmd` is only for cmd
        for a in c.assigns:
            if not persistent or (a.value is None and not a.is_array):
                sites.setdefault(a.name, []).append((i, "dynamic", None))
            elif any(w.expands and not w.segs for w in a.elements) and not a.is_array:
                sites.setdefault(a.name, []).append((i, "dynamic", None))
            elif a.is_array:
                op = "elem" if a.array and not a.elements or (a.array and a.value is not None) else ("append" if a.append else "set")
                if a.value is not None and a.array:  # `a[k]=v`
                    op = "elem"
                sites.setdefault(a.name, []).append((i, op, (list(a.elements), True)))
            else:
                sites.setdefault(a.name, []).append((i, "append" if a.append else "set", ([a.value], False)))
        if c.loop_var:
            items = c.argv[1:]
            sites.setdefault(c.loop_var, []).append((i, "loop", (list(items), True)) if items else (i, "dynamic", None))
        words = [w.text for w in c.argv[1:] if w.static]
        if c.name in ASSIGNING:
            unknown |= {t for t in words if re.fullmatch(r"[A-Za-z_]\w*", t)}
        elif c.name == "printf" and "-v" in words:
            unknown |= set(words[words.index("-v") + 1 : words.index("-v") + 2])
        elif c.name in DECLARATIONS and any(t.startswith("-") and "n" in t for t in words):
            unknown |= {t.split("=")[0] for t in words if not t.startswith("-")}  # a nameref: `declare -n r=x`
    # the environment a line may rely on, said explicitly: nothing else is "known" (`$USER` stays the text `$USER`)
    env = {"HOME": os.path.expanduser("~"), "TMPDIR": os.environ.get("TMPDIR") or "/tmp"}
    if os.environ.get("SHELL"):
        env["SHELL"] = os.environ["SHELL"]
    return VarModel(sites, unknown, env, dialect)


MAX_VARIANTS = 64
_GLOB_CHARS = re.compile(r"[*?\[]")


def subst_word(w: Word, lookup, dialect: str = DEFAULT_DIALECT) -> tuple[list[list[str]], list[str], bool]:
    """The words a shell makes of `w` when the variables in it are KNOWN (variables with one base assignment and `+=`, an
    array or a `for` over words — a SET, a function argument, $PWD/$HOME/$TMPDIR/$SHELL): (variants, unresolved, noglob).
    Each variant is the list of words (usually one); a SET gives one variant per element. A piece whose value is not certain
    stays exactly as written (`$x`, `${x:-…}`, `$(…)` with all its text) and its variables are listed as unresolved.
    Word splitting follows the dialect: bash splits an unquoted value at whitespace (only when the variable is the whole
    word, else unresolved), zsh does not. A glob in a VALUE is a pattern again when bash expands it unquoted; in zsh, or
    quoted, it is a plain name: `noglob` is True then (no pattern in the word comes from anywhere else)."""
    if not w.segs:
        return [[w.text]], [], False
    unresolved: list[str] = []
    options: list[list[str]] = []
    single = len(w.segs) == 1
    literal_glob = any(g[0] == "lit" and not g[2] and _GLOB_CHARS.search(g[1]) for g in w.segs)
    value_glob = pattern_value = False
    for seg in w.segs:
        if seg[0] == "lit":
            options.append([seg[1]])
            continue
        if seg[0] == "opaque":
            arrays = [lookup(n) for n in seg[2]]
            if any(k == "aset" for k, _ in arrays):  # `${a[@]:1}`, `${a[@]/x/}`, `${a[@]:-d}`, `${#a[@]}`, `${!a[@]}`: any operator
                options.append([e for k, v in arrays if k == "aset" for e in v] + [seg[1]])
                pattern_value = pattern_value or any(_GLOB_CHARS.search(e) for k, v in arrays if k == "aset" for e in v)
                continue
            options.append([seg[1]])
            unresolved.extend(seg[2] or ("(expansion)",))
            continue
        name, quoted, text = seg[1], seg[2], seg[3]
        kind, val = lookup(name)
        if kind == "aset":  # an array: every element it ever got, AND the written text — both are judged
            options.append(list(val) + [text])
            for v in val:
                if _GLOB_CHARS.search(v):
                    pattern_value = True  # an element with a glob is a search on the disk
            continue
        if seg[0] == "var" and kind == "list":
            if single and name == "@":
                return [list(val)], [], False  # `"$@"`: one word per argument
            if single and name == "*":
                return [[" ".join(val)] if quoted else list(val)], [], False
        if kind not in ("static", "set"):
            options.append([text])
            unresolved.append(name)
            continue
        values = [val] if kind == "static" else list(val)
        if seg[0] == "op":
            applied = [_apply_spec(seg[4], v) for v in values]
            if any(a is None for a in applied):
                options.append([text])  # not certain in both shells: the written text is judged
                unresolved.append(name)
                continue
            values, kind = applied, "static" if kind == "static" else "set"
        if not quoted and dialect == "bash" and any(re.search(r"\s", v) for v in values) and not single:
            options.append([text])
            unresolved.append(name)
            continue
        options.append(values)
        for v in values:
            if _GLOB_CHARS.search(v):
                if len(seg) > 4 and seg[4] == "~":
                    pattern_value = True  # `${~x}`: zsh globs the value
                elif (kind == "static" or isinstance(v, _Plain)) and (quoted or dialect == "zsh"):
                    value_glob = True  # a name with a star in it, not a pattern
                else:
                    pattern_value = True  # an element / an item / an unquoted value in bash: a pattern
    total = 1
    for o in options:
        total *= len(o)
    if total > MAX_VARIANTS:  # too many possible values to judge each: the adapter REFUSES (it must not fall back to the text)
        return [[w.text]], [*[g[1] for g in w.segs if g[0] in ("var", "op", "arr")], "(too many)"], False
    variants: list[list[str]] = [[""]]
    for o in options:
        variants = [[v[0] + t] for v in variants for t in o]
    out: list[list[str]] = []
    for (v,) in variants:
        if single and w.segs[0][0] == "var" and not w.segs[0][2] and not unresolved:
            if dialect == "bash":
                out.append(v.split())  # an unquoted whole-word value: split, and gone when empty
            else:
                out.append([v] if v else [])
        else:
            out.append([v])
    return out, unresolved, bool(value_glob and not pattern_value and not literal_glob)


# ------------------------------------------------------------------------------------------------ walking


@dataclass(frozen=True)
class _State:
    sure: frozenset[str]  # where the next command runs when everything before it (joined by &&) succeeded
    seen: frozenset[str]  # every directory a command so far may have run in
    known: bool = True  # the directory of the next `&&` successor is exactly `sure`
    any_known: bool = True  # ... on every path (a `cd` that may have failed leaves the earlier directories possible)


def _resolve(target: str, base: str, tilde: bool = True) -> str:
    target = os.path.expanduser(target) if tilde else target
    return os.path.normpath(target if os.path.isabs(target) else os.path.join(base, target))


# builtins that define or change code the model does not see (an alias, a function from a file, the options of the shell): after
# any of them a name means what the line says, not what it usually means
CODE_DEFINERS = {"alias", "unalias", "enable", "disable", "hash", "unhash", "functions", "autoload", "source", ".", "emulate"}


def may_define_code(calls) -> bool:
    """Can the line define or replace code that the model cannot see — so that a name (a program, `pwd`, a filter) no longer
    means what it usually does? ONE question for every rule that trusts a known name: an alias, a builtin that defines or hides
    a command (CODE_DEFINERS), an assignment to the code tables of zsh (`functions[x]=…`, `aliases[x]=…`, also through `typeset`,
    `declare`, `local`, `export` and `${functions[x]:=…}`), `typeset -f` / `-g`, an `eval` of text nobody can read. A function the
    line declares is not part of the question: it is a known name (`calls.functions`), checked by name where it is used."""
    if set(getattr(calls, "assigned_in_expansions", ())) & CODE_ARRAYS:
        return True
    for c in calls:
        if any(a.name in CODE_ARRAYS for a in c.assigns):
            return True
        words = _effective(c.argv)
        if not words or not words[0].static:
            continue
        name = os.path.basename(words[0].text)
        if name == "builtin" or name == "command":  # (`builtin alias`, `command eval`: not in WRAPPERS' value stripping)
            words = words[1:]
            name = os.path.basename(words[0].text) if words and words[0].static else ""
        if name in CODE_DEFINERS:
            return True
        if name == "trap":  # the body runs later, in this shell: it may define any function or alias (static or not)
            body = next((w for w in words[1:] if not (w.static and w.text.startswith("-") and len(w.text) > 1)), None)
            if body is not None and not (body.static and body.text in ("", "-")):
                return True
        if name == "eval" and (c.opaque_code or not all(w.static for w in words[1:])):
            return True
        if name in DECLARATIONS:
            for w in words[1:]:
                # (a word made by an expansion from its first character on may name anything; `FOO=$(date)` names FOO)
                if w.text.startswith(("$", "`")) or re.match(r"-\w*[fg]", w.text) or re.split(r"[=\[]", w.text, maxsplit=1)[0] in CODE_ARRAYS:
                    return True
    return False


def _effective(argv: list[Word]) -> list[Word]:
    """The command with the wrappers (`sudo -u x`, `env A=1`, `nice -n 5`, `exec`, `time`…) stripped."""
    words = list(argv)
    while words and words[0].static and os.path.basename(words[0].text) in WRAPPERS:
        wrapper = os.path.basename(words[0].text)
        words = words[1:]
        value_options = WRAPPER_VALUE_OPTIONS.get(wrapper, set())
        while (
            words
            and words[0].static
            and (words[0].text.startswith("-") or (wrapper == "env" and re.fullmatch(r"\w+=.*", words[0].text)))
        ):
            took_value = words[0].text in value_options
            words = words[1:]
            if took_value and words:
                words = words[1:]
        if wrapper == "timeout" and words:  # the duration
            words = words[1:]
    return words


# WHAT CAN RUN A WORD OF THE ARGV (one rule, two questions — the gate asks both, fail closed):
#  * a LITERAL builtin name (`eval`) given to a program is code only where a shell evaluates it: the shells, the builtins and
#    keywords that take a command, the zsh precommand modifiers (WRAPPERS) and the programs that hand their arguments to a
#    shell (`watch`, `parallel`, `su -c`…) — ARGUMENT_RUNNERS, a list that is finite because the grammar is. A program
#    that starts its argument with execvp cannot run a builtin: `playwright-cli eval "js"` hands `eval` to its own parser.
#    A command nobody can name, a function or an alias of the line is not known to be a program: `eval` stays code.
#  * a DYNAMIC word (`$c`, `$(…)`) may be a program name, and ANY program that execs its arguments runs it (`taskset 1 $c`,
#    `strace $c`, `xargs $c`, `find -exec $c`): no list of launchers is complete, so such a word is data only for the
#    commands of DATA_ONLY — those that never run what they are given — and for nothing else.
ARGUMENT_RUNNERS = {
    "xargs", "parallel", "find", "fd", "watch", "flock", "script", "chrt", "taskset", "ionice", "trap", "alias", "repeat",
    "coproc", "sched", "su", "runuser", "pkexec", "unshare", "nsenter", "chroot", "strace", "ltrace", "entr", "zargs", "eval",
    "source", ".", "foreach", "while", "until", "if", "then", "else", "elif", "do", "!", "{", "(", "fc", "bind", "complete",
    "compgen", "compopt", "mapfile", "readarray", "emulate", "enable", "zle", "vared", "bindkey", "zcompile", "autoload",
    "functions", "compctl", "function", *SHELLS_NAMED,
    # sessions and remote shells: they hand their arguments to a shell (`ssh host eval '…'`, `tmux new-session eval '…'`)
    "ssh", "mosh", "sshpass", "tmux", "screen", "sg", "newgrp", "systemd-run", "at", "batch", "docker", "podman", "kubectl", "lxc",
    "schroot",
}
DATA_ONLY = {
    "echo", "printf", "true", "false", ":", "test", "[", "[[", "((", "let", "export", "declare", "typeset", "local", "readonly",
    "unset", "shift", "sleep", "pwd", "for", "select", "case", "exit", "return", "read", "cd", "pushd", "popd", "dirs",
    "cat", "tac", "head", "tail", "nl", "wc", "uniq", "cut", "paste", "join", "comm", "diff", "cmp", "grep", "egrep", "fgrep",
    "zgrep", "ls", "stat", "file", "du", "date", "basename", "dirname", "realpath", "readlink", "mkdir", "rmdir", "rm", "touch",
    "cp", "mv", "ln", "chmod", "chown", "seq", "expr", "uname", "id", "whoami", "hostname", "tr", "column", "fold", "rev", "od",
    "xxd", "hexdump", "strings", "base64", "md5sum", "sha1sum", "sha256sum", "sha512sum", "b2sum", "cksum",
}


def _script_words(argv: list[Word]) -> tuple[str, list[Word]] | None:
    """('bash', [script word]) for `bash -c SCRIPT`, ('eval', args) for eval; None otherwise."""
    words = _effective(argv)
    if not words or not words[0].static:
        return None
    name = os.path.basename(words[0].text)
    if name == "eval":
        return "eval", words[1:]
    if name not in SHELLS:
        return None
    i = 1
    while i < len(words):
        w = words[i].text if words[i].static else ""
        if w in ("-o", "+o", "-O", "+O"):
            i += 2
            continue
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", w):
            return name, words[i + 1 : i + 2]
        if not w.startswith(("-", "+")):
            return None  # a script file
        i += 1
    return None


# programs that hand an operand to `sh -c` themselves (the operand is shell code, as for a shell with `-c`): the way each one names it
TEXT_RUNNERS = {"watch", "script", "flock", "su", "runuser", "sg", "entr", "parallel", "tmux"}
_TEXT_VALUE_OPTIONS = {"watch": {"-n", "--interval"}}


def _text_operands(argv: list[Word]) -> list[list[Word]]:
    """The operands of `watch -n1 CMD…` (all the words after the options, joined with spaces as watch does), `su|runuser|sg|
    script|flock … -c CMD` / `--command CMD`, `entr -s CMD`, and — each word on its own, nothing else is known — the words of
    `parallel CMD ::: …` and `tmux new-session|send-keys|run-shell|… CMD`: shell code the program runs through `sh -c`."""
    words = _effective(argv)
    if not words or not words[0].static:
        return []
    name = os.path.basename(words[0].text)
    if name not in TEXT_RUNNERS:
        return []
    rest = words[1:]
    out: list[list[Word]] = []
    if name == "watch":
        i = 0
        while i < len(rest):
            w = rest[i].text if rest[i].static else "\0"
            if w == "--":
                i += 1
                break
            if not w.startswith("-") or w == "-":
                break
            i += 2 if w in _TEXT_VALUE_OPTIONS["watch"] else 1
        return [rest[i:]] if rest[i:] else []
    if name in ("parallel", "tmux"):
        for w in rest:
            if w.static and w.text in (":::", "::::", ":::+", "::::+"):
                break
            if not (w.static and w.text.startswith("-")):
                out.append([w])
        return out
    for i, w in enumerate(rest):
        t = w.text if w.static else ""
        value = None
        if name == "entr":
            value = rest[i + 1 : i + 2] if t == "-s" else None
        elif re.fullmatch(r"-[A-Za-z]*c", t) or t == "--command":
            value = rest[i + 1 : i + 2]
        elif t.startswith("--command="):
            value = [Word(t.split("=", 1)[1], "none", False)]
        elif re.fullmatch(r"-c.+", t) and name in ("su", "runuser", "sg"):
            value = [Word(t[2:], "none", False)]
        if value:
            out.append(value)
    return out


def _stdin_interpreter(argv: list[Word]) -> str:
    """Name of the interpreter when this command reads its program from stdin, else ''."""
    words = _effective(argv)
    if not words or not words[0].static:
        return ""
    name = os.path.basename(words[0].text)
    args = [w.text if w.static else "\0dynamic" for w in words[1:]]
    if name in ("source", "."):
        return name if args[:1] in (["/dev/stdin"], ["/dev/fd/0"], ["-"]) else ""
    base = re.sub(r"[\d.]+$", "", name)  # python3.12 → python
    if name in SHELLS:
        if any(re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", a) for a in args):
            return ""
        positional = [a for a in args if not a.startswith(("-", "+"))]
        return name if not positional or "-s" in args else ""
    if base in INTERPRETERS or name in INTERPRETERS:
        if any(a in CODE_FLAGS or (a.startswith("-") and a[1:2] in "cmeEpr" and len(a) == 2) for a in args):
            return ""
        positional = [a for a in args if a == "-" or not a.startswith("-")]
        return name if not positional or positional[0] == "-" else ""
    return ""


_PIPELINE_IDS = itertools.count(1)  # one number per pipeline walked, across nested scripts: `Call.pipes`


class _Shared:
    """What every walker of one pass (the line and the scripts nested in it) shares: how many times each function was declared,
    which functions were taken for a plain wrapper (`wrapper_program`), whether the first pass skipped a decision that only the
    second one (with the values of the variables) can make."""

    def __init__(self) -> None:
        self.defs: dict[str, int] = {}
        self.wrappers: set[str] = set()
        self.programs: set[str] = set()  # the programs a wrapper or a variable was taken to run: no function of that name, ever
        self.deferred = False


_VALUE_WORD = re.compile(r"[A-Za-z0-9_.+=:@%,/-]+")
_SPLIT_SAFE_WORD = re.compile(r"[A-Za-z0-9_=-]+")  # a word of a variable's value that no IFS can split and no glob can match


class _Walker:
    def __init__(self, session_cwd: str, depth: int = 0, dialect: str = DEFAULT_DIALECT, model: VarModel | None = None):
        self.dialect = dialect
        self.shared = _Shared()
        self.certain: frozenset[str] = frozenset()  # variables assigned ONCE, by a plain `NAME=literal` statement of the line itself
        self.counted_above = False  # the `eval` words of the call being walked were counted at the call of its wrapper function
        self.model = model  # values of variables (second pass only): `cd "$D"` is followed when D is known
        self.positional: tuple | None = None
        self.declaring = 0
        self.func_dirs: frozenset[str] = frozenset()
        self.lastpipe = False  # `shopt -s lastpipe`: the last stage of a pipeline runs in this shell (bash; zsh always)
        self.loops = 0  # loops open around the statement being walked
        self.functions: dict[str, dict] = {}  # name -> body of the functions declared so far: analysed again at each call
        self.stack: list[str] = []  # functions being walked (a recursive call is refused)
        self.session = os.path.normpath(session_cwd)
        self.calls: list[Call] = []
        self.dry = 0
        self.depth = depth

    # -- emitting
    def emit(self, call: Call) -> Call:
        call.positional = self.positional
        call.declared = self.declaring > 0 and not self.stack
        if not self.dry:
            self.calls.append(call)
        return call

    def lookup(self, name: str):
        if self.model is None:
            return "unknown", None
        return self.model.value(name, len(self.calls), "function" if self.stack else "top", self.positional)

    def words_of(self, w: Word) -> list[list[str]] | None:
        """The word lists a word makes when everything in it is known (see `subst_word`), else None."""
        variants, unresolved, _ = subst_word(w, self.lookup, self.dialect)
        return None if unresolved else variants

    # -- substitutions found in some JSON (words, redirects, heredocs…)
    def substs(self, node, st: _State, parent: Call | None) -> None:
        for s in _find_subst(node):
            origin = "`" if s.get("Backquotes") else {"CmdSubst": "$(", "ProcSubst": s.get("Op", "<(")}[_need(s, "Type")]
            before = len(self.calls)
            self.stmts(s.get("Stmts") or [], st, True, (), origin)
            if parent is not None:
                parent.substitutions.extend(_toplevel(self.calls[before:]))

    # -- statements
    def stmts(self, items: list[dict], st: _State, sub: bool, inh: tuple[Redirect, ...], origin: str) -> _State:
        for i, s in enumerate(items):
            if i:  # after `;` / newline the previous command may have failed (the last is followed by the caller's operator)
                st = _State(st.seen, st.seen, st.any_known, st.any_known)
            st = self.stmt(s, st, sub, inh, origin)
        return st

    def stmt(self, s: dict, st: _State, sub: bool, inh: tuple[Redirect, ...], origin: str) -> _State:
        own = tuple(_redirect(r) for r in s.get("Redirs") or [])
        redirs = (*own, *inh)
        background = bool(s.get("Background") or s.get("Coprocess"))
        if background:
            self.cmd(s.get("Cmd"), st, True, redirs, origin, s, own)
            return st
        out = self.cmd(s.get("Cmd"), st, sub, redirs, origin, s, own)
        if s.get("Negated"):  # `! cd x && cat`: what follows runs when the command FAILED — wherever it got
            out = self.unknown_dir(out)
        return out

    def cmd(self, c, st, sub, redirs, origin, stmt, own) -> _State:
        t = _need(c, "Type") if c else None
        inherited = tuple(Redirect(r.op, r.target, r.heredoc, r.fd, True) for r in redirs)
        if t is None:  # `> file`, `<<EOF` with no command
            call = self.emit(Call([], list(redirs), st.sure, sub, origin=origin, cwd_known=st.known))
            call.background = bool(stmt.get("Background"))
            self.substs(stmt.get("Redirs") or [], st, call)
            return st
        if t == "CallExpr":
            return self.call(c, st, sub, redirs, origin, stmt)
        if t == "BinaryCmd":
            return self.binary(c, st, sub, inherited, origin)
        if t == "Subshell":
            inner = self.stmts(c.get("Stmts") or [], st, True, inherited, origin)
            self.substs(stmt.get("Redirs") or [], st, None)
            return inner if "subshell-cd" in ABLATE else st  # a subshell does not change the directory of what follows
        if t == "Block":
            out = self.stmts(c.get("Stmts") or [], st, sub, inherited, origin)
            self.substs(stmt.get("Redirs") or [], st, None)
            return out
        if t == "IfClause":
            return self.if_clause(c, st, sub, inherited, origin)
        if t == "WhileClause":
            def while_body(s0):
                cond = self.stmts(c.get("Cond") or [], s0, sub, inherited, origin)
                if c.get("Until"):  # `until cd x; do …`: the body runs while the condition FAILS
                    cond = self.unknown_dir(cond)
                return self.stmts(c.get("Do") or [], cond, sub, inherited, origin)

            return self.loop(while_body, st)
        if t == "ForClause":
            # the words of `for f in WORDS` / `select f in WORDS` are arguments like any other: a path there is judged
            words = [Word("select" if c.get("Select") else "for", "none", False), *(_word(n) for n in _find_words(c.get("Loop")))]
            call = self.emit(Call(words, list(redirs), st.sure, sub, origin=origin, cwd_known=st.known))
            call.loop_var = _text((c.get("Loop") or {}).get("Name") or {})
            self.substs(c.get("Loop"), st, call)
            return self.loop(lambda s0: self.stmts(c.get("Do") or [], s0, sub, inherited, origin), st)
        if t == "CaseClause":
            words = [Word("case", "none", False), *(_word(n) for n in _find_words(c.get("Word")))]
            for item in c.get("Items") or []:
                words += [_word(n) for n in _find_words(item.get("Patterns"))]
            call = self.emit(Call(words, list(redirs), st.sure, sub, origin=origin, cwd_known=st.known))
            self.substs(c.get("Word"), st, call)
            outs = [st]
            for item in c.get("Items") or []:
                self.substs(item.get("Patterns"), st, call)
                outs.append(self.stmts(item.get("Stmts") or [], st, sub, inherited, origin))
            return _join(outs)
        if t == "FuncDecl":
            name = _text(c.get("Name") or {})
            body = _need(c, "Body")
            self.functions[name] = body
            self.shared.defs[name] = self.shared.defs.get(name, 0) + 1
            # the words of the body are emitted where it is declared (nothing disappears even if it is never called); the
            # effect on the directory and the pipeline is analysed where it is CALLED (`call`)
            self.declaring += 1
            try:
                declared = self.stmt(body, st, sub, inherited, "function")
            finally:
                self.declaring -= 1
            self.func_dirs |= declared.seen  # where the body can go: an unknown call (`eval $x`, `$f`) may run it
            return st
        if t == "CoprocClause":
            # a coprocess runs beside the rest of the line and its output comes back through `$COPROC`: nobody follows it
            words = [Word("coproc", "none", False)]
            if c.get("Name"):
                words.append(Word("".join(_lits(c["Name"])) or _text(c["Name"]), "none", False))
            call = self.emit(Call(words, list(redirs), st.sure, sub, origin=origin, cwd_known=st.known))
            call.opaque_code = True
            if c.get("Stmt"):
                self.stmt(c["Stmt"], st, True, inherited, origin)
            return st
        if t == "TimeClause":
            if c.get("Stmt"):
                return self.stmt(c["Stmt"], st, sub, inherited, origin)
            return st
        if t in ("DeclClause", "TestClause", "ArithmCmd", "LetClause"):
            return self.builtin_like(c, t, st, sub, redirs, origin, stmt)
        raise ParseError(f"unsupported command type {t}", "unsupported-command-type", t)

    def if_clause(self, c, st, sub, inh, origin) -> _State:
        cond = self.stmts(c.get("Cond") or [], st, sub, inh, origin) if c.get("Cond") else st
        then = self.stmts(c.get("Then") or [], cond, sub, inh, origin)
        other_in = _State(cond.seen, cond.seen, cond.any_known, cond.any_known)  # the condition may have changed directory and failed
        if c.get("Else"):
            other = self.if_clause(c["Else"], other_in, sub, inh, origin)
        else:
            other = other_in
        return _join([then, other])

    def loop(self, body, st: _State) -> _State:
        if self.loops >= MAX_LOOP_NESTING:
            raise ParseError("loops nested too deeply", "too-deep")
        self.loops += 1
        try:
            self.dry += 1
            try:
                first = body(st)
            finally:
                self.dry -= 1
            wide = _State(st.sure | first.sure, first.seen, first.known, first.any_known)  # the next round starts where it ended
            again = body(wide)
        finally:
            self.loops -= 1
        return _State(st.sure | again.sure, again.seen, st.known and again.known, st.any_known and again.any_known)

    def binary(self, c, st, sub, redirs, origin) -> _State:
        op = _need(c, "Op")
        if op in ("|", "|&"):
            return self.pipeline(c, st, sub, redirs, origin)
        x = self.stmt(_need(c, "X"), st, sub, redirs, origin)
        if op == "&&":
            return self.stmt(_need(c, "Y"), x, sub, redirs, origin)
        # `||`: the right side runs where the left one failed - anywhere the left side went
        y = self.stmt(_need(c, "Y"), _State(x.seen, x.seen, x.any_known, x.any_known), sub, redirs, origin)
        return _State(x.sure | y.sure, y.seen, x.known and y.known, x.any_known and y.any_known)

    def pipeline(self, c, st, sub, redirs, origin) -> _State:
        stages: list[dict] = []
        ops: list[str] = []  # ops[i - 1] joins stage i - 1 and stage i

        def flatten(n):
            cmd = n.get("Cmd")
            if cmd and cmd.get("Type") == "BinaryCmd" and _need(cmd, "Op") in ("|", "|&") and not n.get("Redirs"):
                flatten(_need(cmd, "X"))
                ops.append(cmd["Op"])
                flatten(_need(cmd, "Y"))
            else:
                stages.append(n)

        flatten({"Cmd": c})
        spans: list[tuple[int, int]] = []
        out = st
        for i, stage in enumerate(stages):
            before = len(self.calls)
            last_here = i == len(stages) - 1 and (self.dialect == "zsh" or self.lastpipe) and not self.dry
            if last_here or "pipeline-cd" in ABLATE:  # zsh (bash with `shopt -s lastpipe`) runs the LAST stage in the current shell: its `cd` stays
                out = self.stmt(stage, st, sub, redirs, origin)
            else:
                self.stmt(stage, st, True, redirs, origin)
            spans.append((before, len(self.calls)))
            if i and not self.dry:
                for call in _toplevel(self.calls[before:]):
                    call.piped_in = True
                    call.piped_stderr = ops[i - 1] == "|&"
        if not self.dry:
            pipe_id = next(_PIPELINE_IDS)
            for i, (a, b) in enumerate(spans):
                for call in _toplevel(self.calls[a:b]):
                    call.pipes += ((pipe_id, i),)
            for a, b in spans[:-1]:  # every command of a stage feeds the next stage, not only the last one
                for call in _toplevel(self.calls[a:b]):
                    call.pipes_out = True
            for i, (a, b) in enumerate(spans):
                if any(call.stdin_interpreter and call.piped_in for call in _toplevel(self.calls[a:b])):
                    for j in range(i):
                        for call in _toplevel(self.calls[spans[j][0] : spans[j][1]]):
                            call.pipe_to_shell = True
        return out

    # -- simple command
    def call(self, c, st, sub, redirs, origin, stmt) -> _State:
        argv = [_word(w) for w in c.get("Args") or []]
        assigns = [self.assign(a) for a in c.get("Assigns") or []]
        call = self.emit(Call(argv, list(redirs), st.sure, sub, assigns=assigns, origin=origin, cwd_known=st.known))
        call.background = bool(stmt.get("Background"))
        call.stdin_interpreter = _stdin_interpreter(self.resolved_argv(call) if self.model is not None else argv)
        for part in (c.get("Assigns"), c.get("Args"), stmt.get("Redirs")):
            self.substs(part, st, call)
        for node in c.get("Assigns") or []:  # `functions[f]='code'`, `aliases[x]='code'`: the value IS code
            if node.get("Index") is not None and _text(_need(node, "Name")) in CODE_ARRAYS and node.get("Value"):
                value = _word(node["Value"])
                if value.static:
                    self.run_text(call, st, value.text, "eval")
        after = self.nested_script(call, st)  # `eval cd ..` runs in this shell: its directory carries on
        self.chdir_wrapper(call, st)
        name = argv[0].text if argv and argv[0].static else ""
        if argv and not argv[0].static and argv[0].kinds & {"param", "cmd", "proc"}:
            # the command is named by an expansion: a variable that holds a function's name (`ff=f; $ff`) may `cd`
            variants = self.words_of(argv[0])
            if variants and len(variants) == 1 and len(variants[0]) == 1:
                name = variants[0][0]
            else:
                return self.unknown_dir(after or st)
        if name in self.functions:
            return self.call_function(name, call, after or st, sub, redirs, origin)
        return self.after_call(call, after or st)

    def call_function(self, name: str, call: Call, st: _State, sub, redirs, origin) -> _State:
        """The body of a function, walked again where it is called: with the directory of the call, its commands in the
        pipeline of the call, its `cd` carried on (a function runs in the calling shell)."""
        if name in self.stack:
            raise ParseError("recursive function", "recursive-function")
        if len(self.stack) >= MAX_CALL_DEPTH:
            raise ParseError("functions called too deeply", "too-deep")
        inherited = tuple(Redirect(r.op, r.target, r.heredoc, r.fd, True) for r in redirs)
        # `$1 $2 "$@"` of the body are the arguments of this call when each of them is known
        args: list[str] | None = []
        for w in call.argv[1:]:
            variants = self.words_of(w)
            if variants is None or len(variants) != 1:
                args = None
                break
            args += variants[0]
        saved, self.positional = self.positional, (tuple(args) if args is not None else None)
        saved_counted = self.counted_above
        self.counted_above = bool(self.wrapper_program(name)) and self.function_is_the_command(call, name)
        self.stack.append(name)
        try:
            return self.stmt(self.functions[name], st, sub, inherited, "function")
        finally:
            self.stack.pop()
            self.positional = saved
            self.counted_above = saved_counted

    def assign(self, a: dict) -> Assign:
        array: list[Word] = []
        if a.get("Index") is not None:  # `a[k]=v`: the subscript is a word of the assignment
            array.append(Word("".join(_lits(a["Index"])), "none", False))
        for e in (a.get("Array") or {}).get("Elems") or []:  # `a=(x y)`, `a=([k]=v)`: every index and every value
            if e.get("Index") is not None:
                array.append(Word("[" + "".join(_lits(e["Index"])) + "]", "none", False))
            if e.get("Value"):
                array.append(_word(e["Value"]))
        value = _word(a["Value"]) if a.get("Value") else None  # `a=` has no "Value": the empty string
        elements = [_word(e["Value"]) for e in (a.get("Array") or {}).get("Elems") or [] if e.get("Value")]
        indexed = a.get("Index") is not None
        if indexed and value is not None:
            elements = [value]
        return Assign(
            _text(_need(a, "Name")), value, tuple(array), bool(a.get("Append")), tuple(elements), bool(a.get("Array")) or indexed
        )

    def builtin_like(self, c, t, st, sub, redirs, origin, stmt) -> _State:
        words: list[Word] = []
        decl_assigns: list[Assign] = []
        if t == "DeclClause":
            words.append(Word(_text(c.get("Variant") or {}) or "declare", "none", False))
            for a in c.get("Args") or []:
                if a.get("Name") and (a.get("Value") or a.get("Array") or a.get("Index") is not None):
                    asg = self.assign(a)  # `declare -a a=(P)`, `declare -A a=([k]=P)`: the elements are words of the command
                    decl_assigns.append(asg)
                    v = asg.value or Word("", "none", False)
                    words.append(Word(asg.name + "=" + v.text, v.quoting, v.expands, v.kinds))
                    words += list(asg.array)
                elif a.get("Name"):
                    words.append(Word(_text(a["Name"]), "none", False))
                elif a.get("Value"):
                    words.append(_word(a["Value"]))
        else:
            words.append(Word({"TestClause": "[[", "ArithmCmd": "((", "LetClause": "let"}[t], "none", False))
            for n in _find_words(c):
                words.append(_word(n))
        call = self.emit(Call(words, list(redirs), st.sure, sub, assigns=decl_assigns, origin=origin, cwd_known=st.known))
        call.background = bool(stmt.get("Background"))
        self.substs(c, st, call)
        self.substs(stmt.get("Redirs"), st, call)
        return st

    def chdir_wrapper(self, call: Call, st: _State) -> None:
        """`env -C dir cmd`, `sudo -D dir cmd`: the command runs elsewhere — in any directory seen so far."""
        words = list(call.argv)
        while words and words[0].static and os.path.basename(words[0].text) in WRAPPERS:
            wrapper = os.path.basename(words[0].text)
            for w in words[1:]:
                if not w.static or not w.text.startswith("-"):
                    break
                if (wrapper in ("env", "sudo", "doas") and re.fullmatch(r"-[A-Za-z]*[CD]|--chdir(?:=.*)?|-[CD].+", w.text)) or (
                    wrapper == "env" and w.text.startswith("--chdir")
                ):
                    call.cwds = frozenset({*st.seen, self.session})
                    call.cwd_known = False
                    return
            words = words[1:]

    def resolved_argv(self, call: Call) -> list[Word]:
        """The argv with every word whose value is KNOWN replaced by that value (`c=bash; $c -c …`, `eval $cmd`): the
        scripts a command runs are found in what the shell will run, not in what is written. Unknown stays as written."""
        out: list[Word] = []
        for w in call.argv:
            if not w.static and self.model is not None:
                variants = self.words_of(w)
                if variants is not None and len(variants) == 1:
                    out += [Word(t, "none", False) for t in variants[0]]
                    continue
            out.append(w)
        return out

    def plain_program(self, argv: list[Word], at: int) -> bool:
        """The command word (at `at`) is KNOWN to be a program that only gets its arguments as data (see ARGUMENT_RUNNERS):
        static, no builtin / keyword / launcher, no function and no alias of the line."""
        if at >= len(argv) or not argv[at].static:
            return False
        name = os.path.basename(argv[at].text)
        if name in ARGUMENT_RUNNERS or argv[at].text in self.functions or name in self.functions:
            return False
        return not may_define_code(self.calls)

    def check_wrappers(self) -> None:
        """After a pass: a function taken for a wrapper must have been declared once, and nothing on the line may define code
        the walk does not see (an alias, `functions[…]`, an `eval` of unreadable text) — also AFTER the call that relied on it
        (a loop, a later `eval`). Otherwise the line is refused."""
        sh = self.shared
        if (sh.wrappers or sh.programs) and (
            any(sh.defs.get(n, 0) != 1 for n in sh.wrappers) or any(sh.defs.get(n, 0) for n in sh.programs - sh.wrappers) or may_define_code(self.calls)
        ):
            raise ParseError("a function taken for a wrapper is redefined", "other")

    def wrapper_program(self, name: str) -> str:
        """The program a function of the line hands its arguments to, '' unless the function is exactly
        `name() { [command] prog [static words] $@ ; }` (or `"$@"`): one simple command, no redirection, no assignment, the
        arguments forwarded last; `prog` a plain program (`plain_program`'s test) that is not the function itself — unless it
        is spelled `command prog`, which skips functions — and declared ONCE on the whole line (`parse` checks that at the end,
        for a declaration the walk has not reached yet)."""
        body = self.functions.get(name)
        if body is None or self.shared.defs.get(name, 0) != 1 or "eval-argument" in ABLATE:
            return ""
        if body.get("Redirs") or body.get("Background") or body.get("Negated") or body.get("Coprocess"):
            return ""
        block = body.get("Cmd") or {}
        stmts = block.get("Stmts") or []
        if block.get("Type") != "Block" or len(stmts) != 1:
            return ""
        stmt = stmts[0]
        cmd = stmt.get("Cmd") or {}
        if stmt.get("Redirs") or stmt.get("Background") or stmt.get("Negated") or stmt.get("Coprocess"):
            return ""
        if cmd.get("Type") != "CallExpr" or cmd.get("Assigns") or len(cmd.get("Args") or []) < 2:
            return ""
        words = [_word(a) for a in cmd["Args"]]
        at = 0
        if words[0].static and words[0].text == "command":
            at = 1
        prog, middle, last = words[at], words[at + 1 : -1], words[-1]
        if at + 1 >= len(words) or not prog.static or prog.kinds or not _VALUE_WORD.fullmatch(prog.text) or prog.text.startswith(("-", "+")):
            return ""
        if any(not w.static or w.kinds or w.text == "eval" for w in middle):
            return ""
        if len(last.segs) != 1 or tuple(last.segs[0][:2]) != ("var", "@"):
            return ""
        if name in ARGUMENT_RUNNERS or name in WRAPPERS or name in SHELLS or name in TEXT_RUNNERS or os.path.basename(name) != name:
            return ""  # a function named like a program that runs its operands as code: refuse (it may not be the function that runs)
        base = os.path.basename(prog.text)
        if base in ARGUMENT_RUNNERS or base in WRAPPERS or base in SHELLS or base in TEXT_RUNNERS or may_define_code(self.calls):
            return ""
        if at == 0 and (prog.text in self.functions or base in self.functions):
            return ""  # a function that calls itself (`playwright-cli() { playwright-cli … $@; }`): refused, as before
        return base

    def indirect_plain_program(self, call: Call, argv: list[Word], command_at: int) -> str:
        """The command of a call that has an `eval` argument is not a plain program by its own word (`plain_program` said no),
        but may be one through the line itself: 'wrapper' — a function that only forwards its arguments to a plain program
        (`wrapper_program`); 'variable' — `$PW eval …` where PW was assigned ONE literal by a statement of the line that always
        runs before (a plain `PW=literal` at the top of the line, not in a function, a branch or a loop), whose words are a plain
        program and harmless words (the same in bash, which splits it, and in zsh, which does not); 'pending' — it would be one
        if the values were known (first pass); '' — nothing known: the text is code, as before."""
        if self.declaring or "eval-argument" in ABLATE:
            return ""
        if command_at < len(argv) and argv[command_at].static and argv[command_at].text in self.functions:
            if not self.function_is_the_command(call, argv[command_at].text):
                return ""  # `command f`, `env f`, `sudo f`, `exec f`, `timeout 5 f`…: they skip the functions, `f` is a program there
            prog = self.wrapper_program(argv[command_at].text)
            if prog:
                self.shared.wrappers.add(argv[command_at].text)
                self.shared.programs.add(prog)
                return "wrapper"
            return ""
        head = call.argv[0] if call.argv else None
        if head is None or head.static or len(head.segs) != 1 or head.segs[0][0] != "var" or self.stack:
            return ""
        name = head.segs[0][1]
        if name not in self.certain or name.isdigit() or name in ("@", "*", "#"):
            return ""
        if self.model is None:
            return "pending"
        kind, value = self.model.value(name, len(self.calls), "top", self.positional)
        if kind != "static" or not isinstance(value, str):
            return ""
        parts = value.split(" ")
        if any(not _SPLIT_SAFE_WORD.fullmatch(w) or w == "eval" for w in parts) or parts[0].startswith(("-", "+")):
            return ""
        first = os.path.basename(parts[0])
        if "=" in parts[0] or first in ARGUMENT_RUNNERS or first in WRAPPERS or first in SHELLS or first in TEXT_RUNNERS or first in self.functions:
            return ""
        if may_define_code(self.calls):
            return ""
        self.shared.programs.add(first)
        call.var_head = (name, value)
        return "variable"

    @staticmethod
    def function_is_the_command(call: Call, name: str) -> bool:
        """The function is the command word as written: the first word, or the one after the `time` keyword — never behind a
        launcher or a precommand modifier (`command`, `builtin`, `env`, `sudo`, `exec`, `nohup`, `timeout`, `noglob`…), which
        run a program of that name and not the function."""
        words = call.argv[1:] if call.argv and call.argv[0].static and call.argv[0].text == "time" else call.argv
        return bool(words) and words[0].static and words[0].text == name

    @staticmethod
    def written_command(call: Call) -> bool:
        """The command word is written in the line (`playwright-cli`), not an expansion whose value the walk filled in (`$PW`):
        only then is the name the one the shell runs. A command named by a variable is `indirect_plain_program`'s case."""
        words = call.argv
        at = len(words) - len(_effective(words))
        return at < len(words) and words[at].static

    def nested_script(self, call: Call, st: _State) -> _State | None:
        """The scripts the command runs: `bash -c S`, `eval S` — and the same behind a launcher in its arguments
        (`find -exec sh -c S ';'`, `xargs sh -c S`, `env -i bash -c S`): every shell word of the argv followed by -c."""
        out: _State | None = None
        i = 0
        done: set[int] = set()  # a script reached from two starting words (`sudo bash -c S`) runs once
        argv = self.resolved_argv(call)
        command_at = len(argv) - len(_effective(argv))  # where the command itself starts, after `sudo -u x`, `env A=1`, `time`…
        while i < len(argv):
            found = _script_words(argv[i:])
            if found and found[0] == "eval" and i != command_at and self.counted_above:
                i += 1  # the body of a wrapper function (one call, `prog … $@`): its `eval` words were taken at the call of the function
                continue
            if found and found[0] == "eval" and i != command_at and self.written_command(call) and self.plain_program(argv, command_at):
                # `eval` is a builtin: it is the command word, not an argument that a program may be given (`playwright-cli eval
                # "document.querySelectorAll('.x')"`, `node eval x`). Only where the command is KNOWN to be a plain program: not a
                # command that runs its arguments (`xargs`, `noglob`), not unknown, not a function or an alias of the line
                call.eval_as_argument += 1
                i += 1
                continue
            if found and found[0] == "eval" and i != command_at:
                how = self.indirect_plain_program(call, argv, command_at)
                if how == "wrapper" or how == "variable":
                    call.eval_as_argument += 1  # the same fact as above, reached through a function or a variable of the line
                    i += 1
                    continue
                if how == "pending":  # the first pass cannot know a value: skip what only the second one can settle
                    self.shared.deferred = True
                    try:
                        self.run_script(call, st, *found)
                    except ParseError:
                        pass
                    i += 1
                    continue
            if found and not (found[1] and id(found[1][0]) in done):
                done.update(id(w) for w in found[1][:1])
                state = self.run_script(call, st, *found)
                if found[0] == "eval" and i == 0:
                    out = state  # a top-level eval runs in THIS shell: its directory carries on
            if not found:  # `watch -n1 'cmd'`, `su -c 'cmd'`, `flock f -c 'cmd'`…: the program runs the text through `sh -c`
                for operand in _text_operands(argv[i:]):
                    if id(operand[0]) not in done:
                        done.add(id(operand[0]))
                        self.run_script(call, st, "-c", operand)
            i += 1
        return out

    def run_script(self, call: Call, st: _State, kind: str, words: list[Word]) -> _State | None:
        origin = "eval" if kind == "eval" else "-c"
        if not words or any(not w.static for w in words):
            call.opaque_code = call.opaque_code or bool(words) or kind != "eval"
            return self.unknown_dir(st) if kind == "eval" and words else None
        return self.run_text(call, st, " ".join(w.text for w in words), origin, kind == "eval")

    def run_text(self, call: Call, st: _State, text: str, origin: str, in_this_shell: bool = False) -> _State | None:
        """A script given as text (`-c`, `eval`, `trap`, a here-string to a shell, `functions[f]=…`): walked like the line."""
        global _SRC
        if self.depth >= MAX_DEPTH:
            raise ParseError("scripts nested too deeply", "too-deep")
        inner = _Walker(self.session, self.depth + 1, self.dialect, self.model)
        inner.shared = self.shared
        if in_this_shell:  # `eval` runs in this shell: it knows the functions (and the arguments) of the line
            inner.functions, inner.positional = self.functions, self.positional
        elif origin == "trap":  # a trap runs in this shell too: the functions it defines are the line's functions
            inner.functions = self.functions
        inner.dry = self.dry
        saved_src, _SRC = _SRC, text.encode("utf-8", "surrogateescape")
        try:
            out = inner.stmts(ast(text, self.dialect).get("Stmts") or [], st, True, (), origin)
        finally:
            _SRC = saved_src
        call.substitutions.extend(_toplevel(inner.calls))
        if not self.dry:
            self.calls.extend(inner.calls)
        return out if in_this_shell else None  # `bash -c` is a child process: nothing carries back

    def after_call(self, call: Call, st: _State) -> _State:
        if not call.argv:
            return st
        words = list(call.argv)
        while words and words[0].static and words[0].text in ("builtin", "command"):
            words = words[1:]
        if not words or not words[0].static:
            return st
        name = words[0].text
        if name == "popd":
            return _State(st.seen, st.seen, st.any_known, st.any_known)
        if name in ("alias", "source", "."):
            return self.unknown_dir(st)  # an alias may be `cd`; a sourced file may change directory
        args_static = [w.text for w in words[1:] if w.static]
        if name == "shift" and self.positional is not None:  # `shift [n]`: the arguments of the function move
            n = int(args_static[0]) if args_static and args_static[0].isdigit() else 1
            self.positional = self.positional[n:]
            return st
        if name == "set" and "--" in args_static:  # `set -- a b`: the arguments become these words
            rest = words[1 + [w.text if w.static else "" for w in words[1:]].index("--") + 1 :]
            known = [self.words_of(w) for w in rest]
            self.positional = (
                tuple(t for v in known for t in v[0]) if all(v is not None and len(v) == 1 for v in known) else None
            )
            return st
        if name == "trap" and args_static:  # `trap 'code' EXIT`: the first word is code that runs later
            code = next((w for w in words[1:] if w.static and not w.text.startswith("-")), None)
            if code is not None and code.text not in ("", "-"):
                self.run_text(call, st, code.text, "trap")
            return st
        if name == "shopt" and "lastpipe" in args_static and "-s" in args_static:
            self.lastpipe = True
            return st
        if name == "chdir":
            name = "cd"
        if name not in ("cd", "pushd"):
            return st
        args = []
        for w in words[1:]:
            if w.static and w.text in ("-L", "-P", "-e", "-@", "--") and not args:
                continue
            args.append(w)
        if len(args) > 1:
            return self.unknown_dir(st)
        tilde = True
        resolved = None
        if args and args[0].kinds - {"param"} and not (args[0].kinds & {"tilde", "brace", "cmd", "proc", "arith", "zsh"}):
            variants = self.words_of(args[0]) if self.model is not None else None
            if variants and all(len(v) == 1 for v in variants):
                resolved = [v[0] for v in variants]
        if resolved is not None:
            plain = [t for t in resolved if not _GLOB_CHARS.search(t)]
            globbed = [t for t in resolved if _GLOB_CHARS.search(t)]  # an element of an array / a `for` that is a pattern
            found = set()
            for t in globbed:
                got = self.expand_dirs(t, st.sure)
                if got is None:
                    return self.unknown_dir(st)
                found |= set(got)
            moved = frozenset({_resolve(t, d, False) for t in plain for d in st.sure} | found)
            if not moved:  # nothing matched: the `cd` fails
                return st
            absolute = all(os.path.isabs(t) for t in plain) and not globbed
            return _State(moved, st.seen | moved, st.known or absolute, st.any_known)
        if (
            args
            and args[0].kinds <= {"glob", "brace", "tilde"}
            and args[0].kinds & {"glob", "brace"}
            and all(g[0] == "lit" for g in args[0].segs)
        ):
            # `cd ../Sens*`, `cd ../{a,b}`, `cd ~+/..`: the directories the pattern names, looked up where the line runs
            found = self.expand_dirs(args[0].text, st.sure)
            if found is None:
                return self.unknown_dir(st)
            if not found:  # no match: the `cd` fails and the directory stays
                return st
            moved = frozenset(found)
            return _State(moved, st.seen | moved, st.known, st.any_known)
        if args and args[0].text.startswith("~+") and args[0].kinds <= {"tilde"}:
            moved = frozenset(_resolve(args[0].text[2:].lstrip("/") or ".", d, False) for d in st.sure)
            return _State(moved, st.seen | moved, st.known, st.any_known)
        if not args:
            target = "~" if name == "cd" else None
        elif (
            args[0].kinds <= {"tilde"}
            and args[0].text != "-"
            and not re.match(r"[+-]\d+$", args[0].text)
            and not ("~" in args[0].text and args[0].text != "~" and not args[0].text.startswith("~/"))  # `~-`, `~user`, `~d`
        ):
            target = args[0].text
            tilde = "tilde" in args[0].kinds
        else:
            target = None
        if target is None:
            return self.unknown_dir(st)
        moved = frozenset(_resolve(target, d, tilde) for d in st.sure)
        absolute = os.path.isabs(os.path.expanduser(target) if tilde else target)
        if absolute and "absolute-cd" in ABLATE:
            moved |= st.seen  # the old gate: after a `cd` it could not follow, an absolute `cd` does not bring the line back
        # `cd` may fail: the directories before it stay possible (`seen`), and `known` is only restored for what follows
        # `&&` — after `;` it is `any_known` that counts, and a `cd /abs` does not repair that
        return _State(moved, st.seen | moved, st.known or absolute, st.any_known)

    @staticmethod
    def expand_braces(text: str, limit: int = 64) -> list[str]:
        m = re.search(r"\{([^{}]*)\}", text)
        if not m:
            return [text]
        inner = m.group(1)
        if re.fullmatch(r"-?\d+\.\.-?\d+", inner):
            a, b = (int(x) for x in inner.split(".."))
            options = [str(n) for n in (range(a, b + 1) if a <= b else range(a, b - 1, -1))]
        elif "," in inner:
            options = inner.split(",")
        else:
            return [text]
        out = [text[: m.start()] + o + text[m.end() :] for o in options]
        result: list[str] = []
        for t in out:
            result += _Walker.expand_braces(t, limit)
            if len(result) > limit:
                break
        return result

    def expand_dirs(self, pattern: str, bases) -> list[str] | None:
        """The existing directories a `cd` pattern (glob, braces, `~`, `~+`) names from each base; None: too many to follow."""
        import glob

        global CD_OVERFLOW
        found: set[str] = set()
        for base in bases:
            for text in self.expand_braces(pattern):
                text = base + text[2:] if text.startswith("~+") else (os.path.expanduser(text) if text.startswith("~") else text)
                full = text if os.path.isabs(text) else os.path.join(base, text)
                for m in glob.iglob(full):
                    if os.path.isdir(m):
                        found.add(os.path.normpath(m))
                    if len(found) > CD_LIMIT:
                        CD_OVERFLOW = True
                        return None
        return sorted(found)

    def unknown_dir(self, st: _State) -> _State:
        wide = frozenset({*st.seen, self.session, *self.func_dirs})
        return _State(wide, wide, False, False)


def _toplevel(calls: list[Call]) -> list[Call]:
    """The calls of the list that are not a substitution / nested script of another call in it."""
    nested = {id(c) for call in calls for c in call.substitutions}
    return [c for c in calls if id(c) not in nested]


def _join(states: list[_State]) -> _State:
    sure: frozenset[str] = frozenset()
    seen: frozenset[str] = frozenset()
    known = any_known = True
    for s in states:
        sure |= s.sure
        seen |= s.seen
        known = known and s.known
        any_known = any_known and s.any_known
    return _State(sure, seen, known, any_known)


def _find_words(node) -> list[dict]:
    """Word-like nodes (with Parts) of a test / arithmetic / let command, in source order."""
    found = []
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            if n.get("Type") in ("CmdSubst", "ProcSubst"):
                continue
            if "Parts" in n and n.get("Type") in (None, "Word"):
                found.append(n)
            else:
                stack.extend(reversed(list(n.values())))
        elif isinstance(n, list):
            stack.extend(reversed(n))
    return found


class CallList(list):
    """The calls of a line, plus `assigned_in_expansions`: variables that a `${x:=…}` / `${x=…}` may assign."""

    assigned_in_expansions: frozenset[str] = frozenset()
    model: VarModel | None = None
    functions: frozenset[str] = frozenset()  # the names of the functions the line declares


def _plain_assignments(tree: dict) -> frozenset[str]:
    """Variables the line assigns exactly once, by a plain `NAME=literal` statement of its own top level (not in a function,
    branch, loop, list with `&&` / `||`, subshell or background, not an array, an append or a declaration): the assignment
    always runs, before everything that follows it in the line."""
    count: dict[str, int] = {}
    stack = [tree]
    while stack:  # every assignment anywhere in the tree counts (a second one makes the value uncertain)
        n = stack.pop()
        if isinstance(n, dict):
            if "Name" in n and "Value" in n and n.get("Type") is None and isinstance(n["Name"], dict) and "Value" in n["Name"]:
                count[n["Name"]["Value"]] = count.get(n["Name"]["Value"], 0) + 1
            stack.extend(n.values())
        elif isinstance(n, list):
            stack.extend(n)
    out: set[str] = set()
    for stmt in tree.get("Stmts") or []:
        cmd = stmt.get("Cmd") or {}
        if cmd.get("Type") != "CallExpr" or cmd.get("Args") or stmt.get("Background") or stmt.get("Negated") or stmt.get("Redirs"):
            continue
        for a in cmd.get("Assigns") or []:
            name = (a.get("Name") or {}).get("Value")
            if name and a.get("Value") and not a.get("Append") and not a.get("Array") and a.get("Index") is None:
                out.add(name)
    return frozenset(n for n in out if count.get(n, 0) == 1)


def _expansion_assignments(node) -> set[str]:
    """Names assigned by `${x:=…}` / `${x=…}` anywhere in the tree (also in a nested substitution or script word)."""
    found: set[str] = set()
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, dict):
            if n.get("Type") == "ParamExp" and (n.get("Exp") or {}).get("Op") in ("=", ":="):
                found.add(_text(n.get("Param") or {}))
            stack.extend(n.values())
        elif isinstance(n, list):
            stack.extend(n)
    return found


def parse(command: str, *, cwd: str, dialect: str = DEFAULT_DIALECT) -> list[Call]:
    """Every simple command in the line (also nested ones), in source order, parents before their substitutions.

    Raises ParseError when the line cannot be parsed with certainty. Nothing else escapes: a tree shape this module did
    not expect, or nesting deeper than the Python stack, is a ParseError too (the caller denies on it).
    `dialect` is the grammar shfmt reads (`bash` | `zsh`); scripts nested in `-c` / `eval` are read in the same one."""
    global _SRC
    saved_src, _SRC = _SRC, command.encode("utf-8", "surrogateescape")
    walker = _Walker(cwd, dialect=dialect)
    start = frozenset({walker.session})
    result = CallList()
    try:
        tree = ast(command, dialect)
        walker.certain = _plain_assignments(tree) if "IFS" not in command else frozenset()  # any mention of IFS: values may be split anywhere
        walker.stmts(tree.get("Stmts") or [], _State(start, start), False, (), "top")
        result.assigned_in_expansions = frozenset(_expansion_assignments(tree))
        walker.check_wrappers()
        model = build_model(walker.calls, result.assigned_in_expansions, walker.session, dialect)
        reads = any(k.startswith("$") for c in walker.calls for w in c.argv for k in w.kinds)
        if model.sites or reads or walker.shared.deferred:  # a second walk that follows `cd "$D"` and function arguments by the values of the variables
            walker = _Walker(cwd, dialect=dialect, model=model)
            walker.certain = _plain_assignments(tree) if "IFS" not in command else frozenset()
            walker.stmts(tree.get("Stmts") or [], _State(start, start), False, (), "top")
            walker.check_wrappers()
            model = build_model(walker.calls, result.assigned_in_expansions, walker.session, dialect)
        result.model = model
    except ParseError:
        raise
    except (RecursionError, KeyError, TypeError, ValueError, IndexError, AttributeError) as e:
        raise ParseError(f"cannot walk the syntax tree ({type(e).__name__})", "walk-error") from e
    finally:
        _SRC = saved_src
    result.functions = frozenset(walker.functions)
    result.extend(walker.calls)
    return result
