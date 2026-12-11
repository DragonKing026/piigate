"""Human consent instead of a gate denial: hard labels, the command key and the per-session consent store.

A denial with a label outside `HARD` may be turned into a question to the human. The store remembers, per session, which
exact commands the human has allowed; the agent cannot write it (the gate treats the directory as `filter-files`).
"""

import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from . import config

# Denials that are never offered for consent: they protect the filter itself or cannot be judged by a human.
HARD = frozenset(
    {
        "filter-files", "mcp-piigate", "human-only", "human-only-precise", "piigate-subcommand", "marker-dir",
        "internal-error", "other",
    }
)
# Denials where the gate could not read what the command does: it may reach the pseudonym map or other protected files.
# They still ask (the user's decision), but with a warning. A label unknown to `shadow.REASON_LABELS` counts as opaque too.
OPAQUE = frozenset(
    {
        "zsh-syntax", "nul-byte", "quotes-unparsed", "built-script", "unexpanded-braces", "defined-code", "cannot-parse",
        "code-the-tree-cannot-read", "autoload-fpath", "zsh-code", "expansion-runs-code", "dot-glob-shopt", "coproc",
        "print-prompt", "substituted-operand", "text-to-shell", "stdin-interpreter", "xargs-program", "env-assign",
        "receiver-env", "wrapper", "unknown-location", "unknown-receiver", "function", "rebound-names", "filter-options",
        "pager-command", "filter-program", "unfiltered-opaque", "names-passed-on",
    }
)
ASK_MODES = {"default", "acceptEdits", "plan"}  # the human can be asked in the permission dialog
# no permission dialog: ask for the password in a window; no mode at all is not proof that a dialog exists
PASSWORD_MODES = {"auto", "bypassPermissions", None}
FILE_TTL_S = 24 * 3600
PENDING_TTL_S = FILE_TTL_S  # safe that long: a pending entry is bound to the tool_use_id of the asked call
SUDO = "/usr/bin/sudo"
DIALOG_TIMEOUT_S = 120
PRECHECK_TIMEOUT_S = 5
NOPASSWD = "sudo needs no password here (NOPASSWD), so consent cannot be proven"
REASON_MAX = 290
_IGNORED_INPUT = ("description", "timeout")
BASH_KEYS = frozenset({"command", "description", "timeout"})  # a plain foreground command: nothing else may be consented


def is_hard(reason: str) -> bool:
    """True when the denial has no label or its label is in `HARD`. Read the label before any `str` operation (it is lost)."""
    label = getattr(reason, "label", None)
    return label is None or label in HARD


def is_opaque(reason: str) -> bool:
    """True when the gate could not read what the command does (labels in `OPAQUE`, or any label the shadow does not know)."""
    from . import shadow  # lazily: it is only needed when asking

    label = getattr(reason, "label", None)
    return label in OPAQUE or label not in shadow.REASON_LABELS


# The only Bash command form consent is offered for: the inner command in a subshell, stderr joined to stdout, and the
# exit code printed by an `echo` that itself succeeds. A failing command would otherwise end in PostToolUseFailure,
# whose error text (the raw output) reaches Claude and cannot be replaced by a hook. The newline after `(` keeps `((`
# arithmetic out.
WRAP_PREFIX = "(\n"
WRAP_SUFFIX = '\n) 2>&1; echo "[exit $?]"'
_WRAP_TAIL = " 2>&1; "  # between the subshell's `)` and the echo


def wrap(command: str) -> str:
    return WRAP_PREFIX + command + WRAP_SUFFIX


def _offset(node: dict, key: str) -> int | None:
    pos = node.get(key)
    return pos.get("Offset", 0) if isinstance(pos, dict) else None


def _wrapper_tree(tree: dict, command: str) -> bool:
    """The shfmt tree is exactly: one subshell whose `(` is the first byte and whose `)` is the one of WRAP_SUFFIX, with
    the single redirection `2>&1`, then `echo` spanning exactly the rest of WRAP_SUFFIX. Unknown fields fail."""
    stmts = tree.get("Stmts")
    if not (isinstance(stmts, list) and len(stmts) == 2 and set(tree) <= {"Type", "Stmts", "Pos", "End"}):
        return False
    first, second = stmts
    if set(first) - {"Pos", "End", "Position", "Semicolon", "Cmd", "Redirs"} or set(second) - {"Pos", "End", "Position", "Cmd"}:
        return False  # Negated, Background, Coprocess, Disown, assignments…
    close = len((command[: -len(WRAP_SUFFIX)] + "\n").encode("utf-8", "surrogateescape"))  # byte offset of the `)`
    sub = first.get("Cmd") or {}
    if sub.get("Type") != "Subshell" or _offset(sub, "Lparen") != 0 or _offset(sub, "Rparen") != close:
        return False
    redirs = first.get("Redirs")
    if not (isinstance(redirs, list) and len(redirs) == 1):
        return False
    r = redirs[0]
    parts = (r.get("Word") or {}).get("Parts") or []
    if not (
        r.get("Op") == ">&"
        and (r.get("N") or {}).get("Value") == "2"
        and len(parts) == 1
        and parts[0].get("Type") == "Lit"
        and parts[0].get("Value") == "1"
        and set(r) <= {"Pos", "End", "OpPos", "Op", "N", "Word"}
    ):
        return False
    echo = second.get("Cmd") or {}
    args = echo.get("Args") or []
    head = (args[0].get("Parts") or []) if args else []
    return (
        echo.get("Type") == "CallExpr"
        and set(echo) <= {"Type", "Pos", "End", "Args"}
        and len(args) == 2
        and len(head) == 1
        and head[0].get("Type") == "Lit"
        and head[0].get("Value") == "echo"
        and _offset(second, "Pos") == close + 1 + len(_WRAP_TAIL)
        and _offset(second, "End") == len(command.encode("utf-8", "surrogateescape"))
    )


def is_wrapped(command) -> bool:
    """`command` is exactly `wrap(inner)` with a non-blank inner, and the shell parser (in every grammar the gate
    judges it in) proves the inner cannot leave the subshell. Anything unproven — a parse error, no shfmt — is not."""
    if not (
        isinstance(command, str)
        and command.startswith(WRAP_PREFIX)
        and command.endswith(WRAP_SUFFIX)
        and command[len(WRAP_PREFIX) : -len(WRAP_SUFFIX)].strip()
    ):
        return False
    try:
        from . import shell, shell_gate

        return all(_wrapper_tree(shell.ast(command, d), command) for d in shell_gate.AstGate.dialects_for_shell())
    except Exception:  # noqa: BLE001 — fail closed: not the wrapper
        return False


def offerable(tool: str, tool_input: dict) -> bool:
    """Whether the shape of this call may be offered for consent at all (the label decides the rest, `is_hard`). Bash:
    only a plain foreground command — any other input key (`run_in_background`, `dangerouslyDisableSandbox`…) keeps
    the plain denial: a background call returns its output later, through BashOutput or the task output file, which
    the filter never sees — and only in the wrapper form (`is_wrapped`)."""
    if tool == "Bash":
        return bash_keys_ok(tool_input) and is_wrapped(tool_input["command"])
    return True


def bash_keys_ok(tool_input: dict) -> bool:
    return isinstance(tool_input.get("command"), str) and set(tool_input) <= BASH_KEYS


def command_key(session_id: str, tool: str, tool_input: dict, cwd: str) -> str:
    """The identity of one command in one session and one working directory (`cat people.csv` allowed in a test repo is
    not allowed in a PHI project); `description` and `timeout` do not change it, any other byte does."""
    rest = {k: v for k, v in tool_input.items() if k not in _IGNORED_INPUT}
    payload = json.dumps([session_id, cwd, tool, rest], sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8", "surrogatepass")).hexdigest()


def enabled(cfg: dict) -> bool:
    """On when the key is missing or exactly `true`; any other value (a string, a number, null) means off."""
    return cfg.get("consent", True) is True


class Outcome(str):
    """A result of `confirm_password` ("granted", "refused", "cancelled", "unavailable") with an optional `detail`
    saying why — it compares and formats as the plain word."""

    detail = ""

    def __new__(cls, value: str, detail: str = ""):
        obj = super().__new__(cls, value)
        obj.detail = detail
        return obj


def have_display() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def confirm_password(
    description: str,
    timeout_s: float = DIALOG_TIMEOUT_S,
    *,
    sudo: str | None = None,
    need_display: bool = True,
    shown: str | None = None,
) -> str:
    """Human consent by the user's password: `sudo -k -A true [shown]` (changes nothing) with the rootwhy dialog as the
    askpass program. The agent does not know the password. `shown` is passed as the argument of `true`: rootwhy displays
    the exact argv sudo runs, so the human sees the whole command, not text the agent claims. Consent is decided by sudo's
    exit code, not by the exit code of the rootwhy found in PATH: a substituted program can at most supply a wrong
    password. The environment is stripped of inherited ROOTWHY_*/JAKO_ROOT_*/SUDO_* variables. Returns "granted",
    "refused", "cancelled" or "unavailable" (no rootwhy, no screen when `need_display`, time limit, failure to run, or
    sudo that needs no password at all — checked first with `sudo -k -n true`: with NOPASSWD the dialog would prove
    nothing), as an `Outcome` whose `detail` may say why."""
    if need_display and not have_display():
        return Outcome("unavailable", "no screen")
    rootwhy = shutil.which("rootwhy")
    if rootwhy is None:
        return Outcome("unavailable", "rootwhy not found")
    if len(description) > REASON_MAX:
        description = description[: REASON_MAX - 1] + "…"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("ROOTWHY_", "JAKO_ROOT_", "SUDO_"))}
    env["PATH"] = "/usr/bin:/bin"
    try:
        nopasswd = subprocess.run(
            [sudo or SUDO, "-k", "-n", "/usr/bin/true"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=PRECHECK_TIMEOUT_S,
            check=False,
        ).returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return Outcome("unavailable", "sudo could not be run")
    if nopasswd:
        return Outcome("unavailable", NOPASSWD)
    try:
        fd, state = tempfile.mkstemp(prefix="piigate-consent.", dir=os.environ.get("XDG_RUNTIME_DIR") or None)
    except OSError:
        return Outcome("unavailable")
    os.close(fd)
    env = dict(env)
    env.update(
        SUDO_ASKPASS=os.path.realpath(rootwhy),
        ROOTWHY_MODE="askpass",
        ROOTWHY_STATE=state,
        ROOTWHY_REASON=description,
        ROOTWHY_EXPLAIN=json.dumps(
            {
                "/usr/bin/true": "does nothing — only checks your password; its argument is the exact command piigate "
                "asks you to allow"
            }
        ),
    )
    try:
        try:
            code = subprocess.run(
                [sudo or SUDO, "-k", "-A", "--", "/usr/bin/true", *([shown] if shown is not None else [])],
                env=env,
                stdin=subprocess.DEVNULL,
                timeout=timeout_s,
                check=False,
            ).returncode
        except (subprocess.TimeoutExpired, OSError):
            return Outcome("unavailable", "no answer in time or sudo could not be run")
        try:
            cancelled = Path(state).read_text().strip() == "cancelled"
        except OSError:
            cancelled = False
    finally:
        Path(state).unlink(missing_ok=True)
    if code == 0:
        return Outcome("granted")
    return Outcome("cancelled" if cancelled else "refused")


class Store:
    """Consents of one session: a JSON file `consents/<sha256(session_id)[:32]>.json` (0600, directory 0700)."""

    def __init__(self, session_id: str):
        self.dir = config.data_dir() / "consents"
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.dir, 0o700)
        name = hashlib.sha256(session_id.encode("utf-8", "surrogatepass")).hexdigest()[:32] + ".json"
        self.path = self.dir / name
        self._purge()

    def _purge(self) -> None:
        limit = time.time() - FILE_TTL_S
        for p in self.dir.iterdir():
            with contextlib.suppress(OSError):
                st = p.lstat()
                if not (stat.S_ISREG(st.st_mode) and st.st_mtime < limit):
                    continue
                # a lock whose .json still exists is in use: unlinking it would let two processes lock different inodes
                if p.name.endswith(".json.lock") and p.with_suffix("").exists():
                    continue
                p.unlink()

    @contextlib.contextmanager
    def _locked(self):
        """Yields the state dict; whatever the block leaves in it is written back atomically."""
        lock_fd = os.open(self.dir / (self.path.name + ".lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            state = self._read()
            yield state
            self._write(state)
        finally:
            os.close(lock_fd)  # closing releases the lock

    def _read(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        granted = data.get("granted")
        pending = data.get("pending")
        return {
            "granted": [k for k in granted if isinstance(k, str)] if isinstance(granted, list) else [],
            # tool_use_id → [command key, time asked]
            "pending": (
                {
                    i: [v[0], v[1]]
                    for i, v in pending.items()
                    if isinstance(i, str)
                    and isinstance(v, list)
                    and len(v) == 2
                    and isinstance(v[0], str)
                    and isinstance(v[1], int | float)
                }
                if isinstance(pending, dict)
                else {}
            ),
        }

    def _write(self, state: dict) -> None:
        tmp = self.dir / f"{self.path.name}.{secrets.token_hex(8)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f)
        os.replace(tmp, self.path)

    def is_granted(self, key: str) -> bool:
        return key in self._read()["granted"]

    def grant(self, key: str) -> None:
        with self._locked() as state:
            if key not in state["granted"]:
                state["granted"].append(key)

    def add_pending(self, key: str, tool_use_id: str) -> None:
        """The gate asked the human about this one call (`tool_use_id`): only the PostToolUse of that same call may
        turn it into a grant — a refused call never runs, so its id never comes back."""
        if not (isinstance(tool_use_id, str) and tool_use_id):
            raise ValueError("a pending consent needs the tool_use_id of the call")
        with self._locked() as state:
            now = time.time()
            state["pending"] = {i: v for i, v in state["pending"].items() if now - v[1] <= PENDING_TTL_S}
            state["pending"][tool_use_id] = [key, now]

    def promote_pending(self, key: str, tool_use_id) -> bool:
        """The call `tool_use_id` was pending for this very key (and not expired) → granted; True when it was. Another
        call with the same input (another id), or the same id with another input, promotes nothing."""
        if not (isinstance(tool_use_id, str) and tool_use_id):
            return False
        with self._locked() as state:
            entry = state["pending"].get(tool_use_id)
            if entry is None or entry[0] != key:
                return False
            del state["pending"][tool_use_id]
            if time.time() - entry[1] > PENDING_TTL_S:
                return False
            if key not in state["granted"]:
                state["granted"].append(key)
            return True
