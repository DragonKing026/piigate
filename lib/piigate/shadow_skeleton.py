"""Anonymous "skeletons" of Bash commands for the shadow mode (task 380).

The shadow counts how often the old and the syntax-tree gate differ; to aim a fix at the right construct one also has to see
WHAT KIND of command it was. A skeleton keeps the structure of a command and nothing it says: every word becomes a class.

What a skeleton can hold (and nothing else — `is_clean` checks it again before anything is written or shown):
  - a program name, only at a command position and only from the closed list `PROGRAMS` (shells, wrappers, common tools);
    any other program is `<cmd>`;
  - a flag (`-c`, `-rf`, `--output`) only after a program from that list, without its value; a flag that does not look like a
    plain option name is `<flag>`;
  - operators and constructs: `| || && & ; ;; |& ( ) { }`, redirections (`>`, `>>`, `<`, `<<`, `<<<`, `2>&1` …), `$(`…`)`, backticks,
    `<(`…`)`, `>(`…`)`, `=(`…`)`, `$(())`, `for/while/if/case/function` and the other keywords of `KEYWORDS`, `${…}` as its kind
    (`${<var>:-}`, `${(f)<sub>}`: the zsh flags are letters, the operand is dropped), globs as classes (`*`, `**`, `?`, `[]`,
    `<extglob>`) and zsh qualifiers as `<zsh-qual:flags>` (letters of the qualifier only, never a value or code);
  - `NAME=` of an assignment or `$NAME` only for a name from `KNOWN_VARS`, else `<var>`;
  - every other word as a class: `<word>`, `<path>`, `<quoted>`, `<number>`, `<heredoc>` (the body is never read into the
    skeleton), `<comment>`.

So the skeleton has no argument, path, file name, variable value, text of a quote or of a heredoc, and no length of any
of them (a long word is one class, like a short one). It is a lexer over the raw text, not the syntax tree: it also works
when `shfmt` could not parse the line. It never raises on odd input (an unterminated quote, a stray `)`); the caller still
catches everything, because a skeleton must never matter for a decision."""

from __future__ import annotations

import re

from . import shell

MAX_INPUT = 20000  # characters read; the rest is `<more>`
MAX_TOKENS = 160
MAX_DEPTH = 6  # nesting of `$(`, backticks, `<(`
MAX_SKELETON = 700
MAX_TOKEN_CHARS = 200  # a single token (a word with expansions) longer than this becomes `<more>`

_BUILTINS = (
    "cd echo printf test [ [[ true false exit return export unset set shift source . eval exec read let local declare typeset "
    "readonly alias unalias type command builtin trap wait kill jobs fg bg pwd pushd popd dirs umask ulimit getopts hash history fc "
    "print whence where autoload setopt unsetopt emulate zmodload zstyle bindkey compgen complete shopt enable disable rehash "
    "noglob nocorrect time :"
)
_TOOLS = (
    "ls cat head tail grep egrep fgrep rg ag fd find sed awk gawk cut sort uniq wc tr tee xargs diff cmp cp mv rm mkdir rmdir touch "
    "ln chmod chown chgrp stat file du df date sleep env sudo doas timeout nice nohup ionice bash sh zsh dash ksh python python3 "
    "node npm npx pnpm yarn pip pip3 uv php composer ruby perl go cargo rustc make cmake gcc cc git gh docker curl wget ssh scp rsync "
    "sftp jq yq tar gzip gunzip zip unzip bzip2 xz basename dirname realpath readlink which whoami id uname hostname ps top htop "
    "pgrep kill systemctl journalctl less more bat column paste join comm tac rev nl od xxd hexdump base64 md5sum sha1sum sha256sum "
    "sha512sum b2sum cksum openssl mysql mariadb psql sqlite3 piigate shfmt shellcheck ruff pytest lsof ss ip ping dig tree mktemp "
    "free uptime ffmpeg convert pandoc man tmux screen vim nvim nano code open xdg-open pbcopy xclip wl-copy ollama claude"
)
PROGRAMS = frozenset((_BUILTINS + " " + _TOOLS).split()) | shell.SHELLS | shell.INTERPRETERS | (shell.WRAPPERS - {"-"})
KEYWORDS = frozenset(
    {"if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "case", "esac", "in", "function", "select", "time",
     "coproc", "{", "}", "!", "[[", "]]"}
)
# after these a command follows (the command position stays)
_KEEP_CMD = frozenset({"if", "then", "elif", "else", "while", "until", "do", "time", "coproc", "{", "!"})
_WRAPPERS = frozenset({"env", "sudo", "doas", "nice", "nohup", "exec", "command", "builtin", "time", "setsid", "stdbuf", "timeout",
                       "noglob", "nocorrect", "xargs", "ionice"})
_ASSIGN_PROGS = frozenset({"export", "declare", "local", "typeset", "readonly", "env", "set"})
KNOWN_VARS = frozenset(
    "HOME PATH PWD OLDPWD USER LOGNAME SHELL LANG LANGUAGE LC_ALL LC_CTYPE TZ EDITOR VISUAL PAGER TERM TMPDIR XDG_CONFIG_HOME "
    "XDG_DATA_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR XDG_DOCUMENTS_DIR HOSTNAME UID EUID PPID RANDOM LINENO IFS PS1 CI DEBUG NODE_ENV "
    "VIRTUAL_ENV PYTHONPATH GOPATH CARGO_HOME DISPLAY SSH_AUTH_SOCK ZDOTDIR PIIGATE_CONFIG_DIR PIIGATE_DATA_DIR SHELL_SHADOW "
    "fpath path cdpath manpath reply REPLY match MATCH BASH_SOURCE BASH_REMATCH FUNCNAME PIPESTATUS pipestatus status".split()
)
_SPECIAL_VARS = "@*#?$!-0"

# the operators and constructs that may be the token at an error position (`at`)
OPERATORS = ("|", "||", "&&", "&", ";", ";;", ";;&", ";&", "|&", "(", ")", "()", "<", ">", ">>", "<<", "<<-", "<<<", "<>", ">|", "&>", "&>>",
             "<&", ">&", "$(", "`", "<(", ">(", "=(", "$(())")
AT_TOKENS = frozenset(OPERATORS) | KEYWORDS

_NUMBER = re.compile(r"[+-]?[0-9]+(?:[.,][0-9]+)?\Z")
_ASSIGN_HEAD = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\+?=)(.*)\Z", re.S)
_ARRAY_HEAD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=\Z")
# short options: ONE letter (it cannot carry a word), or a bundle from this closed table of well-known ones (`-rf`, `-la`, `-xzf`);
# any other cluster is `<flag>` — `-Ilib`, `-Sdb`, `-dxyz`, `-pSECRET` are an option with a value glued to it
KNOWN_SHORT_BUNDLES = frozenset(
    "rf fr rn nr rv vr ri ir rl lr rs sr rh rI Rn nR Rf al la lh hl lah alh ltr lt tl lS Sl lA Al alt lart lrt ltra "
    "xf cf tf xzf xzvf czf czvf tzf xvf cvf tvf xjf cjf xJf cJf zxvf zcvf zxf "
    "in ni il li iv vi ic ci iw wi cl lc nl ln vn nv wl lw rc cr ra ar rw wr xr rx an na ne en lv vl 1".split()
)
_SHORT_FLAG_ONE = re.compile(r"-[A-Za-z]\Z")


def _short_flag(name: str) -> bool:
    return bool(_SHORT_FLAG_ONE.match(name)) or (name[:1] == "-" and name[1:] in KNOWN_SHORT_BUNDLES)


# the letters of zsh `${(…)}` parameter flags, ONLY as a combination from this table (`${(f)x}`, `${(kv)h}`, `${(qq)x}`); any other
# is `(<flags>)`
KNOWN_PARAM_FLAGS = frozenset(
    "f @ k v kv vk j s u U L P Q q qq qqq qqqq o O on On oa Oa oi Oi @f f@ @k @v @kv Q@ fU Uf z Z w W X l r e m %".split()
)
# long options: a closed list too (a name made up by the user is `<flag>`, like any other word)
KNOWN_LONG_FLAGS = frozenset(
    """all almost-all append archive author binary bytes check classify color count debug decode delete depth dereference
    directory dry-run encoding exclude exec expression fields file files first follow force format from header help human-readable
    ignore-case include inplace no-ignore hidden glob type fixed-strings word-regexp line-number files-with-matches count-matches context after-context before-context input interactive invert-match json jobs keep-going lines list long max-count max-depth message
    name-only name-status newer no-color no-cache no-clobber no-edit no-verify no-pager null number numeric-sort oneline only
    output parents pattern port preserve print print0 progress quiet raw rebase recursive regexp reverse root rsh silent size
    skip sort stat stdin summary tags target text timeout to unique unified update user verbose version versions watch wc
    with-filename without-filename write yes zero""".split()
)
_PARAM_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-]")
_PARAM_OP = re.compile(r":?[-=?+]|##?|%%?|//?|/[#%]|\^\^?|,,?|~~?|:(?![-=?+])")
_REDIR = re.compile(r"([0-9]{1,2})?(>&|<&)([0-9]{1,2}|-)|([0-9]{1,2})?(&>>|&>|>>|>\||<<<|<<-|<<|<>|>|<)")
_OPS = ("|&", "||", "|", "&&", "&", ";;&", ";;", ";&", ";")
# one zsh glob qualifier: a letter or symbol WITHOUT a value (`.`, `N`, `om`, `[1,3]`), or with a number that is dropped; anything
# else (a name, a pattern, `e:code:`, `+func`) is not a qualifier
_QUAL_ITEM = r"(?:[NDMT./@=p*%^-]|[oO][nmcdLa]|\[[0-9]+(?:,[0-9]+)?\]|[rwxAIERWX]|[mac][-+]?[0-9]+[smhdwM]?|L[-+]?[0-9]+[kmgp]?|Y[0-9]+)"
_QUAL = re.compile(rf"(?:#q)?({_QUAL_ITEM}{{1,6}})\Z")
_QUAL_PIECE = re.compile(_QUAL_ITEM)
# what a qualifier looks like once its values are dropped (the generator's output and the check's input)
_QUAL_OUT = r"(?:[NDMT./@=p*%^-]|[oO][nmcdLa]|\[\]|[rwxAIERWX]|[mac]|L|Y)"


def _is_digits(text: str) -> bool:
    """ASCII digits only (`str.isdigit` accepts digits of other scripts)."""
    return bool(text) and all("0" <= c <= "9" for c in text)


def _qual_flag(piece: str) -> str:
    """One qualifier without its value: `m-1` → `m`, `[1,3]` → `[]`."""
    return "[]" if piece[0] == "[" else piece[0] if piece[0] in "macLY" and len(piece) > 1 else piece


_VAR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class _Lexer:
    def __init__(self, text: str, record_spans: bool = True):
        self.s = text
        self.n = len(text)
        self.i = 0
        self.toks = 0
        self.size = 0  # characters of the tokens so far (the budget `MAX_SKELETON`)
        self.stopped = False
        self.depth = 0
        self.heredocs: list[tuple[str, bool]] = []
        self.spans: list[tuple[int, int, str, str]] | None = [] if record_spans else None
        self.cmd = True
        self.prog: str | None = None
        self.wrapper = False
        self.expect: str | None = None
        self.in_test = False
        self.redir = False
        self.skip_value = False

    # ------------------------------------------------------------------------------------------------ output

    def emit(self, out: list, text: str, kind: str, start: int) -> None:
        over = len(text) > MAX_TOKEN_CHARS
        if over:  # a word built of very many parts: one marker, never a cut in the middle of a lexeme
            text = "<more>"
        if self.toks >= MAX_TOKENS or self.size + len(text) + 1 > MAX_SKELETON - 16:
            if not self.stopped:
                out.append("<more>")
            self.stopped = True
            return
        self.toks += 1
        self.size += len(text) + 1
        out.append(text)
        if over:
            self.stopped = True
        if self.spans is not None:
            self.spans.append((start, max(self.i, start + 1), text, kind))

    # ------------------------------------------------------------------------------------------------ sequences

    def seq(self, term: str | None) -> str:
        """Tokens up to the closing `)` (term `)` or `array`) or to the end; the closing `)` is consumed."""
        s = self.s
        out: list[str] = []
        saved = (self.cmd, self.prog, self.wrapper, self.expect, self.in_test, self.redir)
        self.cmd, self.prog, self.wrapper, self.expect, self.in_test, self.redir = term != "array", None, False, None, False, False
        paren = 0
        try:
            while self.i < self.n and not self.stopped:
                c = s[self.i]
                if c in " \t":
                    self.i += 1
                elif c == "\n":
                    self.i += 1
                    self.read_heredocs()
                    if not (out and out[-1] == ";"):
                        self.emit(out, ";", "op", self.i - 1)
                    self.reset_cmd()
                elif c == "\\" and s[self.i + 1 : self.i + 2] == "\n":
                    self.i += 2
                elif c == "#":
                    j = s.find("\n", self.i)
                    start = self.i
                    self.i = self.n if j < 0 else j
                    self.emit(out, "<comment>", "word", start)
                elif c == ")" and paren == 0 and term in (")", "array"):
                    self.i += 1
                    break
                elif self.operator(out, paren) is not None:
                    paren = self._paren
                else:
                    self.word(out)
        finally:
            self.cmd, self.prog, self.wrapper, self.expect, self.in_test, self.redir = saved
        return " ".join(out)

    _paren = 0

    def reset_cmd(self) -> None:
        self.cmd, self.prog, self.wrapper, self.expect = True, None, False, None
        self.redir = self.skip_value = False

    def operator(self, out: list, paren: int) -> bool | None:
        """Consumes an operator or a redirection at the position; None when it is a word."""
        s, i = self.s, self.i
        self._paren = paren
        if s.startswith(("<(", ">(", "(#"), i):
            return None
        m = _REDIR.match(s, i)
        if m:
            fd, op, tail = (m.group(1), m.group(2), m.group(3)) if m.group(2) else (m.group(4), m.group(5), "")
            self.i = m.end()
            if op in ("<<", "<<-"):
                self.emit(out, (fd or "") + op, "op", i)
                self.heredoc_delimiter(out)
            else:
                self.emit(out, (fd or "") + op + tail, "op", i)
                self.redir = not tail
            return True
        for op in _OPS:
            if s.startswith(op, i):
                self.i += len(op)
                self.emit(out, op, "op", i)
                if not (self.in_test and op in ("&&", "||")):
                    self.reset_cmd()
                return True
        if s.startswith("()", i):
            self.i += 2
            self.emit(out, "()", "op", i)
            self.reset_cmd()
            return True
        c = s[i]
        if c == "(":
            self.i += 1
            self._paren = paren + 1
            self.emit(out, "(", "op", i)
            self.reset_cmd()
            return True
        if c == ")":
            self.i += 1
            self._paren = max(paren - 1, 0)
            self.emit(out, ")", "op", i)
            self.reset_cmd()  # a `)` that closes a `case` pattern: a command follows
            return True
        return None

    def heredoc_delimiter(self, out: list) -> None:
        s = self.s
        dash = s[self.i - 1 : self.i] == "-"
        while self.i < self.n and s[self.i] in " \t":
            self.i += 1
        start = self.i
        while self.i < self.n and s[self.i] not in " \t\n|&;<>()":
            self.i += 1
        delimiter = re.sub(r"['\"\\]", "", s[start : self.i])
        if delimiter:
            self.heredocs.append((delimiter, dash))
            self.emit(out, "<heredoc>", "word", start)

    def read_heredocs(self) -> None:
        """At a newline: the bodies of the heredocs opened on the line are skipped (never read into the skeleton)."""
        s = self.s
        while self.heredocs:
            delimiter, dash = self.heredocs.pop(0)
            while self.i < self.n:
                j = s.find("\n", self.i)
                line = s[self.i : self.n if j < 0 else j]
                self.i = self.n if j < 0 else j + 1
                if (line.lstrip("\t") if dash else line) == delimiter:
                    break

    # ------------------------------------------------------------------------------------------------ words

    def word(self, out: list) -> None:
        s, n = self.s, self.n
        start = self.i
        items: list[tuple[str, str]] = []  # ("lit", text) | ("q", "") | ("glob", text) | ("sub", rendered)
        lit: list[str] = []

        def flush() -> None:
            if lit:
                items.append(("lit", "".join(lit)))
                lit.clear()

        while self.i < n and not self.stopped:
            c = s[self.i]
            if c in " \t\n|&;)":
                break
            if c in "<>":
                if s[self.i + 1 : self.i + 2] == "(" and not items and not lit:
                    flush()
                    self.i += 2
                    items.append(("sub", c + "(" + self.nested(")") + ")"))
                    continue
                break
            if c == "=" and s[self.i + 1 : self.i + 2] == "(" and not items and not lit:
                self.i += 2
                items.append(("sub", "=(" + self.nested(")") + ")"))
                continue
            if c == "(":
                flush()
                if self.paren_in_word(items):
                    continue
                break
            if c == "'":
                flush()
                j = s.find("'", self.i + 1)
                items.append(("q", ""))
                if j < 0:
                    items.append(("sub", "<unterminated>"))
                    self.i = n
                else:
                    self.i = j + 1
            elif c == '"':
                flush()
                self.double_quoted(items)
            elif c == "$" and s[self.i + 1 : self.i + 2] == "'":
                flush()
                j = self.i + 2
                while j < n and s[j] != "'":
                    j += 2 if s[j] == "\\" else 1
                items.append(("q", ""))
                self.i = min(j + 1, n)
            elif c == "$":
                text = self.expansion()
                if text is None:
                    lit.append("$")
                    self.i += 1
                else:
                    flush()
                    items.append(("sub", text))
            elif c == "`":
                flush()
                items.append(("sub", self.backtick()))
            elif c == "\\":
                if s[self.i + 1 : self.i + 2] != "\n":
                    lit.append(s[self.i + 1 : self.i + 2] or "\\")
                self.i += 2
            elif c in "*?":
                flush()
                if c == "*" and items and items[-1] == ("glob", "*"):
                    items[-1] = ("glob", "**")
                else:
                    items.append(("glob", c))
                self.i += 1
            elif c == "[":
                j = self.i + 1
                while j < n and j < self.i + 64 and s[j] not in " \t\n]":  # bounded: a run of `[` must not be quadratic
                    j += 1
                if j < n and s[j] == "]" and j > self.i + 1:
                    flush()
                    items.append(("glob", "[]"))
                    self.i = j + 1
                else:
                    lit.append(c)
                    self.i += 1
            else:
                lit.append(c)
                self.i += 1
        flush()
        if self.i == start:
            self.i += 1
            return
        self.render(items, out, start)

    def paren_in_word(self, items: list) -> bool:
        """A `(` inside a word: an array assignment, a zsh glob qualifier or an extended glob. False: it is an operator."""
        s = self.s
        if len(items) == 1 and items[0][0] == "lit" and _ARRAY_HEAD.match(items[0][1]):
            self.i += 1
            items.append(("sub", "(" + self.nested("array") + ")"))
            return True
        if not (any(k == "glob" for k, _ in items) or s[self.i + 1 : self.i + 2] == "#"):
            return False
        close = self.matching_paren(self.i)
        if close < 0:
            return False
        content = s[self.i + 1 : close]
        if not content or re.search(r"\s", content):
            return False
        m = _QUAL.match(content)
        if m:
            flags = "".join(_qual_flag(p) for p in _QUAL_PIECE.findall(m.group(1)))
            items.append(("sub", "<zsh-qual:" + flags[:16] + ">"))
        else:
            items.append(("glob", "<extglob>"))
        self.i = close + 1
        return True

    def matching_paren(self, i: int) -> int:
        s, depth, j = self.s, 0, i
        while j < self.n and j < i + 400:
            c = s[j]
            if c == "\\":
                j += 1
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return j
            j += 1
        return -1

    def nested(self, term: str) -> str:
        """The sequence inside `$(`, `<(`, `=(`, `a=(`: the position is just after the opening."""
        if self.depth >= MAX_DEPTH:
            j = self.matching_paren(self.i - 1)
            self.i = self.n if j < 0 else j + 1
            return "<deep>"
        self.depth += 1
        try:
            return self.seq(term)
        finally:
            self.depth -= 1

    def double_quoted(self, items: list) -> None:
        s, n = self.s, self.n
        self.i += 1
        pending = False
        closed = False
        before = len(items)
        while self.i < n:
            c = s[self.i]
            if c == '"':
                self.i += 1
                closed = True
                break
            if c == "\\":
                self.i += 2
                pending = True
            elif c == "$" and (text := self.expansion()) is not None:
                if pending:
                    items.append(("q", ""))
                    pending = False
                items.append(("sub", text))
            elif c == "`":
                if pending:
                    items.append(("q", ""))
                    pending = False
                items.append(("sub", self.backtick()))
            else:
                pending = True
                self.i += 1
        if pending or len(items) == before:
            items.append(("q", ""))
        if not closed:
            items.append(("sub", "<unterminated>"))

    def backtick(self) -> str:
        s = self.s
        j = self.i + 1
        while j < self.n and s[j] != "`":
            j += 2 if s[j] == "\\" else 1
        inner = s[self.i + 1 : j].replace("\\`", "`")
        self.i = min(j + 1, self.n)
        if self.depth >= MAX_DEPTH:
            return "`<deep>`"
        sub = _Lexer(inner, record_spans=False)
        sub.depth, sub.toks, sub.size = self.depth + 1, self.toks, self.size
        text = sub.seq(None)
        self.toks, self.size = sub.toks, sub.size
        return "`" + text + "`"

    def expansion(self) -> str | None:
        """`$…` at the position: the rendered expansion and the position after it, or None (a plain `$`)."""
        s = self.s
        nxt = s[self.i + 1 : self.i + 2]
        if nxt == "(":
            if s[self.i + 2 : self.i + 3] == "(":
                j = self.matching_paren(self.i + 1)
                self.i = self.n if j < 0 else j + 1
                return "$(())"
            self.i += 2
            return "$(" + self.nested(")") + ")"
        if nxt == "{":
            return self.parameter()
        m = _VAR_NAME.match(s, self.i + 1)
        if m:
            self.i = m.end()
            return "$" + (m.group(0) if m.group(0) in KNOWN_VARS else "<var>")
        if _is_digits(nxt):
            self.i += 2
            return "$<number>"
        if nxt and nxt in _SPECIAL_VARS:
            self.i += 2
            return "$" + nxt
        return None

    def parameter(self) -> str:
        """`${…}` as its kind only: a known variable name or `<var>`, zsh flags (letters), subscripts and the operator without its operand."""
        s = self.s
        j, depth = self.i + 2, 1
        while j < self.n:
            c = s[j]
            if c == "\\":
                j += 1
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if j >= self.n:
            self.i = self.n
            return "${<unterminated>}"
        body = s[self.i + 2 : j]
        self.i = j + 1
        r = "${"
        if body[:1] in ("!", "#") and len(body) > 1:
            r += body[0]
            body = body[1:]
        if body.startswith("("):
            close = body.find(")")
            if close > 0:
                m = re.match(r"[A-Za-z@%]{0,8}", body[1:close])
                flags = m.group(0) if m else ""
                r += "(" + (flags if flags in KNOWN_PARAM_FLAGS else "<flags>") + ")"
                body = body[close + 1 :]
        if body.startswith(("$", "`", "(", '"')):
            return r + "<sub>}"
        m = _PARAM_NAME.match(body)
        if m:
            name = m.group(0)
            r += name if name in KNOWN_VARS or (len(name) == 1 and name in _SPECIAL_VARS) else "<number>" if _is_digits(name) else "<var>"
            body = body[m.end() :]
        if body.startswith("["):
            k = body.find("]")
            if k > 0:
                r += "[]"
                body = body[k + 1 :]
        m = _PARAM_OP.match(body)
        if m:
            r += m.group(0)
        return r + "}"

    # ------------------------------------------------------------------------------------------------ classes

    @staticmethod
    def lit_class(text: str, whole: bool) -> str:
        if text == "/":
            return "/"
        if _NUMBER.match(text) or (not whole and _is_digits(text)):
            return "<number>"
        if "/" in text or text.startswith("~") or (whole and text.startswith(".")):
            return "<path>"
        return "<word>"

    def compose(self, items: list) -> str:
        parts: list[str] = []
        whole = len(items) == 1
        for kind, text in items:
            piece = self.lit_class(text, whole) if kind == "lit" else "<quoted>" if kind == "q" else text
            if not (parts and parts[-1] == piece and piece.startswith("<") and kind in ("lit", "q")):
                parts.append(piece)
        return "".join(parts)

    def render(self, items: list, out: list, start: int) -> None:
        """One word: a program, a keyword, a flag, an assignment or a class."""
        redir, self.redir = self.redir, False
        if not items:
            return
        first = items[0]
        text = first[1] if first[0] == "lit" and len(items) == 1 else None
        if redir:
            self.emit(out, self.compose(items), "word", start)
            return
        if self.expect == "var":
            self.emit(out, "<var>", "word", start)
            self.expect = "in:for"
            return
        if self.expect in ("in:for", "in:case") and text == "in":
            self.emit(out, "in", "kw", start)
            self.cmd = False
            self.expect = None
            return
        subject = self.expect == "subject"
        if subject:
            self.expect = "in:case"
        elif self.expect in ("in:for", "in:case"):
            self.expect = None
        if self.expect == "name" and text is not None:
            self.emit(out, "<var>", "word", start)
            self.expect = None
            self.cmd = True  # the body follows (`{`)
            return
        if first[0] == "lit" and (self.cmd or self.prog in _ASSIGN_PROGS) and not subject:
            m = _ASSIGN_HEAD.match(first[1])
            if m:
                name, op, rest = m.groups()
                head = (name if name in KNOWN_VARS else "<var>") + op
                tail = ([("lit", rest)] if rest else []) + items[1:]
                self.emit(out, head + (self.compose(tail) if tail else ""), "word", start)
                if self.cmd:
                    self.prog = None  # `A=1 cmd`: the command follows the assignment
                return
        if self.cmd and text is not None and not subject:
            if text in KEYWORDS:
                self.emit(out, text, "kw", start)
                self.prog = None
                if text == "for" or text == "select":
                    self.expect = "var"
                    self.cmd = False
                elif text == "case":
                    self.expect = "subject"
                    self.cmd = False
                elif text == "function":
                    self.expect = "name"
                    self.cmd = False
                elif text == "[[":
                    self.in_test = True
                    self.cmd, self.prog = False, "[["
                elif text in _KEEP_CMD:
                    self.cmd = True
                else:
                    self.cmd = False
                return
            if self.wrapper and _NUMBER.match(text):
                self.emit(out, "<number>", "word", start)
                return
            if self.wrapper and self.skip_value:  # the value of an option of the wrapper (`sudo -u NAME`)
                self.skip_value = False
                self.emit(out, self.compose(items), "word", start)
                return
            if self.wrapper and text.startswith("-") and text != "-":
                self.skip_value = text in shell.WRAPPER_VALUE_OPTIONS.get(self.prog or "", ())
                self.emit(out, self.flag(text, ""), "word", start)
                return
            name = text if text in PROGRAMS else "<cmd>"
            self.emit(out, name, "word", start)
            self.prog = name if name != "<cmd>" else None
            self.wrapper = text in _WRAPPERS
            self.cmd = self.wrapper
            return
        if self.cmd and not subject:  # a command that is built (an expansion, a quote): unknown
            self.emit(out, self.compose(items), "word", start)
            self.prog, self.wrapper, self.cmd = None, False, False
            return
        if text is not None and text in ("]]", "]") and (self.in_test or self.prog in ("[", "test", "[[")):
            self.emit(out, text, "kw", start)
            self.in_test = self.in_test and text != "]]"
            return
        if first[0] == "lit" and first[1].startswith("-") and len(first[1]) > 1 and self.prog is not None and not subject:
            m = re.match(r"(--?[^=]*)(=?)(.*)\Z", first[1], re.S)
            head, eq, rest = m.groups()
            tail = ([("lit", rest)] if rest else []) + items[1:]
            if not _NUMBER.match(first[1]) or eq:
                self.emit(out, self.flag(head, eq) + (self.compose(tail) if eq and tail else ""), "word", start)
                return
        self.emit(out, self.compose(items), "word", start)

    @staticmethod
    def flag(name: str, eq: str) -> str:
        if name in ("-", "--"):
            return name
        return (name if _short_flag(name) or (name.startswith("--") and name[2:] in KNOWN_LONG_FLAGS) else "<flag>") + (eq if eq == "=" else "")


# ---------------------------------------------------------------------------------------------------------- the check

_CLASS = r"<(?:word|path|quoted|number|cmd|var|flag|sub|heredoc|comment|deep|more|extglob|unterminated|flags|zsh-qual:" + _QUAL_OUT + r"{0,6})>"
_NAMES = "|".join(re.escape(x) for x in sorted(PROGRAMS | KEYWORDS | KNOWN_VARS, key=lambda x: (-len(x), x)))
_LEXEMES = re.compile(
    "|".join(
        (
            _CLASS,
            r"\$\{[#!]?(?:\((?:" + "|".join(sorted(map(re.escape, KNOWN_PARAM_FLAGS), key=lambda x: (-len(x), x))) + r")\))?",
            r"[0-9]{0,2}(?:&>>|&>|>>|>\||<<<|<<-|<<|<>|>&|<&|>|<)(?:[0-9]{1,2}|-)?",
            rf"(?<![A-Za-z0-9_-])(?:{_NAMES})(?![A-Za-z0-9_-])",
            r"(?<![A-Za-z0-9_-])--(?:" + "|".join(sorted(map(re.escape, KNOWN_LONG_FLAGS), key=lambda x: (-len(x), x))) + r")(?![A-Za-z0-9_-])",
            r"(?<![A-Za-z0-9_])-(?:[A-Za-z]|" + "|".join(sorted(map(re.escape, KNOWN_SHORT_BUNDLES), key=lambda x: (-len(x), x))) + r")(?![A-Za-z0-9_])",
        )
    )
)


def is_clean(skeleton: str) -> bool:
    """True when the text holds only what a skeleton may hold: the lexemes above and ASCII punctuation and spaces — no other
    letter, digit or non-ASCII character. The writer and the reader both ask, so a corrupt or alien file cannot show a word."""
    if not isinstance(skeleton, str) or len(skeleton) > MAX_SKELETON + 40:
        return False
    rest = _LEXEMES.sub(" ", skeleton)
    return re.fullmatch(r"[ -/:-@\[-^`{-~]*", rest) is not None


def _error_offset(command: str, message: str | None) -> int | None:
    m = re.search(r"(?:^|\s)([0-9]{1,6}):([0-9]{1,6})(?::|\s)", message or "")
    if not m:
        return None
    line, col = int(m.group(1)), int(m.group(2))
    lines = command.split("\n")
    if not 1 <= line <= len(lines):
        return None
    head = lines[line - 1].encode("utf-8", "replace")[: max(col - 1, 0)].decode("utf-8", "ignore")
    return sum(len(x) + 1 for x in lines[: line - 1]) + len(head)


def skeleton(command: str, error_message: str | None = None) -> tuple[str, str]:
    """(skeleton, at). `at` is the operator or keyword at the position `shfmt` reported (from its message), else ""."""
    text = command[:MAX_INPUT]
    lex = _Lexer(text)
    out = lex.seq(None)
    if len(command) > MAX_INPUT or lex.i < lex.n:
        out += " <more>"
    if len(out) > MAX_SKELETON:  # the lexer keeps to the budget; this is the net: never cut inside a lexeme
        out = "<more>"
    at = ""
    offset = _error_offset(text, error_message)
    if offset is not None and lex.spans:
        for start, end, token, kind in lex.spans:
            if start <= offset < end and kind in ("op", "kw") and token in AT_TOKENS:
                at = token
                break
    if not is_clean(out):
        raise ValueError("the skeleton holds something outside the closed lists")
    return out, at
