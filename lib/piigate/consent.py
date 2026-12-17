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
        "code-the-tree-cannot-read", "autoload-fpath", "zsh-code", "locale-quote", "ansi-c-escape", "expansion-runs-code", "dot-glob-shopt", "coproc",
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
# `sudo -k -A -- /abs/program …`: the only form rootwhy 3 answers as the askpass program (rootwhy's parse_sudo_cmdline:
# exactly `-k -A --`, then an absolute normalised path). Without `--` rootwhy refuses ("askpass mode is only for sudo -A")
# and sudo fails — the 1.1.4 trial on Ubuntu with rootwhy 3.0.1; rootwhy 2 also took the form without `--`.
SUDO_FLAGS = ["-k", "-A", "--"]
SUDO_PREFIX_LEN = 1 + len(SUDO_FLAGS)  # argv[SUDO_PREFIX_LEN] is the program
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


# The only Bash command form consent is offered for: the command as the text of a quoted heredoc fed to `bash` (no
# expansion inside, so the command is data to the outer shell — no parser is needed to see it cannot break out), stderr
# joined to stdout, and the exit code printed by an `echo` that itself succeeds. A failing command would otherwise end
# in PostToolUseFailure, whose error text (the raw output) reaches Claude and cannot be replaced by a hook. The inner
# commands' stdin is the rest of the heredoc script.
WRAP_DELIMITER = "PIIGATE"
WRAP_PREFIX = f"bash 2>&1 <<'{WRAP_DELIMITER}'\n"
WRAP_SUFFIX = f'\n{WRAP_DELIMITER}\necho "[exit $?]"'


def wrap(command: str) -> str:
    return WRAP_PREFIX + command + WRAP_SUFFIX


def wrapped_inner(command) -> str | None:
    """The inner command when `command` is exactly `wrap(inner)`: a non-blank inner with no line that could end the
    heredoc (a line equal to the delimiter, also with surrounding blanks — zsh and bash differ in details). Otherwise
    None. Plainness (no CR or control characters) is checked by the caller with the password window's rules."""
    if not (isinstance(command, str) and command.startswith(WRAP_PREFIX) and command.endswith(WRAP_SUFFIX)):
        return None
    inner = command[len(WRAP_PREFIX) : -len(WRAP_SUFFIX)]
    if not inner.strip() or any(line.strip() == WRAP_DELIMITER for line in inner.splitlines()):
        return None
    return inner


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


ASKPASS_SYSTEM = "/usr/local/bin/rootwhy"
ASKPASS_DIRS = ("/usr/local/bin", "/usr/local")  # root-owned and not group/other-writable too
ASKPASS_OWNER_UID = 0
ASKPASS_MODE = 0o755  # exactly the rule `piigate status` checks (system.ROOTWHY_MODE)
NO_ROOT_ROOTWHY = "root-owned rootwhy not installed"
_ENV_KEEP = (  # what a dialog needs to appear on the user's screen; nothing else is inherited in system mode
    "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_SESSION_TYPE", "LANG", "LC_ALL", "TERM",
)


def _trusted(st: os.stat_result, kind) -> bool:
    return kind(st.st_mode) and st.st_uid == ASKPASS_OWNER_UID and not st.st_mode & 0o022


def askpass() -> str | None:
    """The askpass program. User mode: `rootwhy` from PATH (as before). System mode: only `ASKPASS_SYSTEM`, and only when
    it is a regular file (not a symlink) owned by root with mode exactly 0755 (the rule `piigate status` checks), in
    root-owned directories that are not group/other-writable; anything else → None (denied): a program the agent can
    replace would show the human a dialog of its choosing."""
    if not config.system_mode():
        return shutil.which("rootwhy")
    try:
        st = os.lstat(ASKPASS_SYSTEM)
        if not _trusted(st, stat.S_ISREG) or stat.S_IMODE(st.st_mode) != ASKPASS_MODE:
            return None
        if not all(_trusted(os.stat(d), stat.S_ISDIR) for d in ASKPASS_DIRS):
            return None
    except OSError:
        return None
    return ASKPASS_SYSTEM


def sudo_env() -> dict:
    """Environment for sudo. User mode: the inherited one without ROOTWHY_*/JAKO_ROOT_*/SUDO_*. System mode: built from
    scratch (display variables only), so no `LD_*`, `SUDO_ASKPASS` or `ROOTWHY_*` of the caller gets through."""
    if config.system_mode():
        env = {k: os.environ[k] for k in _ENV_KEEP if k in os.environ}
        if runtime := config.runtime_base():
            env["XDG_RUNTIME_DIR"] = runtime
    else:
        env = {k: v for k, v in os.environ.items() if not k.startswith(("ROOTWHY_", "JAKO_ROOT_", "SUDO_"))}
    env["PATH"] = "/usr/bin:/bin"
    return env


def _make_state() -> str | None:
    """A scratch file for rootwhy's answer. System mode: this user's runtime directory from `config.runtime_base()` or a
    private directory under the data directory — never `$XDG_RUNTIME_DIR` from the environment."""
    directory = os.environ.get("XDG_RUNTIME_DIR") or None
    if config.system_mode():
        directory = config.runtime_base()
        if directory is None:
            fallback = config.data_dir() / "run"
            try:
                fallback.mkdir(parents=True, exist_ok=True, mode=0o700)
                os.chmod(fallback, 0o700)
            except OSError:
                return None
            directory = str(fallback)
    try:
        fd, state = tempfile.mkstemp(prefix="piigate-consent.", dir=directory)
    except OSError:
        return None
    os.close(fd)
    return state


def sudo_argv(program: str, *args: str, sudo: str = SUDO) -> list[str]:
    """The sudo command line for `run_privileged`: `sudo -k -A -- PROGRAM ARGS…` (SUDO_FLAGS)."""
    return [sudo, *SUDO_FLAGS, program, *args]


def run_privileged(
    argv: list[str],
    description: str,
    explain: dict,
    timeout_s: float = DIALOG_TIMEOUT_S,
    *,
    need_display: bool = True,
    capture_stderr: bool = False,
) -> str:
    """Runs `argv` (starts with sudo, then `-k -A …`) with the rootwhy dialog as the askpass program: `askpass()` only
    (system mode: the root-owned copy, never PATH), the environment from `sudo_env()` and `SUDO_ASKPASS` set explicitly.
    A `sudo -k -n true` precheck first: with NOPASSWD the dialog would prove nothing. Returns "granted" (exit 0),
    "refused", "cancelled" or "unavailable" as an `Outcome`; `detail` says why (`capture_stderr`: for "refused" it is the
    last lines of the command's stderr, so a window can show the helper's reason)."""
    if argv[1:SUDO_PREFIX_LEN] != SUDO_FLAGS or not argv[SUDO_PREFIX_LEN:][:1] or not argv[SUDO_PREFIX_LEN].startswith("/"):
        raise ValueError(f"not a sudo_argv() command line (rootwhy would refuse it): {argv[:SUDO_PREFIX_LEN + 1]}")
    if need_display and not have_display():
        return Outcome("unavailable", "no screen")
    rootwhy = askpass()
    if rootwhy is None:
        return Outcome("unavailable", NO_ROOT_ROOTWHY if config.system_mode() else "rootwhy not found")
    if len(description) > REASON_MAX:
        description = description[: REASON_MAX - 1] + "…"
    env = sudo_env()
    try:
        nopasswd = subprocess.run(
            [argv[0], "-k", "-n", "/usr/bin/true"],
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
    state = _make_state()
    if state is None:
        return Outcome("unavailable")
    env = dict(env)
    env.update(
        SUDO_ASKPASS=rootwhy if config.system_mode() else os.path.realpath(rootwhy),
        ROOTWHY_MODE="askpass",
        ROOTWHY_STATE=state,
        ROOTWHY_REASON=description,
        ROOTWHY_EXPLAIN=json.dumps(explain),
    )
    try:
        try:
            done = subprocess.run(
                argv, env=env, stdin=subprocess.DEVNULL, timeout=timeout_s, check=False,
                stderr=subprocess.PIPE if capture_stderr else None, text=capture_stderr or None, errors="replace" if capture_stderr else None,
            )  # fmt: skip
            code, err = done.returncode, (done.stderr or "") if capture_stderr else ""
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
    if cancelled:
        return Outcome("cancelled")
    tail = "\n".join(err.strip().splitlines()[-4:])[:600]
    return Outcome("refused", tail or (f"exit code {code}" if capture_stderr else ""))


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
    exit code, not by the exit code of the askpass program: a substituted program can at most supply a wrong password.
    The askpass is `askpass()` — in system mode only the root-owned /usr/local/bin/rootwhy. Returns "granted",
    "refused", "cancelled" or "unavailable" (no rootwhy, no screen when `need_display`, time limit, failure to run, or
    sudo that needs no password at all — see `run_privileged`), as an `Outcome` whose `detail` may say why."""
    explain = {
        "/usr/bin/true": "does nothing — only checks your password; its argument is the exact command piigate asks you "
        "to allow"
    }
    argv = sudo_argv("/usr/bin/true", *([shown] if shown is not None else []), sudo=sudo or SUDO)
    return run_privileged(argv, description, explain, timeout_s, need_display=need_display)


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

    def pending_mismatch(self, key: str, tool_use_id) -> bool:
        """True when the call `tool_use_id` is pending (not expired) for another key than `key`: the id the human was asked
        about comes back with other input, directory, tool or session. Nothing is promoted or removed."""
        if not (isinstance(tool_use_id, str) and tool_use_id):
            return False
        with self._locked() as state:
            entry = state["pending"].get(tool_use_id)
            return entry is not None and entry[0] != key and time.time() - entry[1] <= PENDING_TTL_S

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
