"""piigate-admin: the root helper — the ONLY writer of the system configuration (`config.SYSTEM_DIR`, /etc/piigate).

It runs as root (`sudo -A …`; the askpass dialog shows the whole argv, so what the human sees is exactly what gets
written). It trusts nothing from the caller: operations come only from argv (no stdin), settings are checked against the
schema, and the only user file it reads is a project's `.claude/piigate.json` (opened with O_NOFOLLOW). Threat model: an
agent on the same Unix account can call it too, write any user file, plant symlinks and race changes.

Commands (exit 0 ok, 1 refused or failed, 2 usage):

    set <key>=<value> | <list>+=<item> | <list>-=<item> … [--opis <text>]
    restore <id> [--opis <text>]
    project-add <dir>                        (uid from PKEXEC_UID; additions only, otherwise refused)
    project-approve <dir> <expected> …       (uid from SUDO_UID)
    history                                  (prints dziennik.jsonl; root only — the directory is 0700)

`project-approve` `<expected>` is the human-visible description of the difference between the approved snapshot and
the current project file: one argv item per entry, in the Op syntax `<field>-=<value>` for an entry that is gone
and `<field>+=<value>` for one that was added. Fields: sensitive_columns, directories, tables, extensions (value =
the string), patterns (value = `LABEL:pattern`), consent (value = `true`/`false`). The set of items must equal the
actual difference exactly — otherwise nothing is written (the file changed after the dialog was shown, or the caller
lied). A difference containing control characters is refused: the dialog could not show it faithfully.

Layout under SYSTEM_DIR: `config.json` (0644, overrides only), `projekty/<key>.json` (0644, snapshots),
`historia/<YYYYmmdd-HHMMSS>[-N].json` (0600, the configuration as it was BEFORE the change) and `historia/dziennik.jsonl`
(0600, one JSON line per change). SYSTEM_DIR is 0755, `projekty/` 0755, `historia/` 0700. A lock file serialises writers.
"""

import contextlib
import fcntl
import json
import os
import re
import secrets
import stat
import sys
import time
import unicodedata
from dataclasses import dataclass

from . import FilterError, config, project, schema

MAX_ARGV_BYTES = 64 * 1024
MAX_PROJECT_FILE = 1024 * 1024
MAX_DESCRIPTION = 300
KEY_RE = re.compile(r"[A-Za-z0-9_.]+")
ID_RE = re.compile(r"\d{8}-\d{6}(?:-\d+)?")
ACTIONS = ("=", "+=", "-=")
LIST_KINDS = ("path_list", "str_list", "regex_list")
INT_RE = re.compile(r"-?\d{1,18}")
FLOAT_RE = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?")


class AdminError(Exception):
    """A refusal with a human-readable reason (exit 1); nothing was written."""


@dataclass(frozen=True)
class Op:
    key: str
    action: str  # "=" | "+=" | "-="
    value: str


# --- argv -> operations -------------------------------------------------------------------------------------


def _printable(text: str, what: str) -> None:
    """No control, format or line-separator characters: the dialog must show exactly what is written."""
    for ch in text:
        if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp", "Cs", "Co", "Cn"):
            raise AdminError(f"{what}: control or invisible character U+{ord(ch):04X} is not allowed")


def parse_ops(args: list[str]) -> list[Op]:
    """Splits every argument at the FIRST `=` (a `+`/`-` right before it makes the action `+=` / `-=`); the value is
    taken literally (spaces, `=`, Polish letters stay as they are)."""
    ops = []
    for arg in args:
        i = arg.find("=")
        if i < 1:
            raise AdminError(f"{arg!r}: expected key=value, list+=item or list-=item")
        action = arg[i - 1 : i + 1] if arg[i - 1] in "+-" else "="
        key = arg[: i - (len(action) - 1)]
        if not KEY_RE.fullmatch(key):
            raise AdminError(f"{key!r}: not a setting key")
        value = arg[i + 1 :]
        _printable(value, key)
        ops.append(Op(key, action, value))
    return ops


def format_ops(ops: list[Op]) -> list[str]:
    return [f"{op.key}{op.action}{op.value}" for op in ops]


def _path_problem(value: str) -> str | None:
    """The helper writes root-only paths: no `..` segment, no `~user`, no `{documents}x` (schema._is_path allows them)."""
    if ".." in value.split("/"):
        return "a `..` segment is not allowed"
    for prefix in ("~", "{documents}"):
        if value.startswith(prefix) and value[len(prefix) :] not in ("",) and not value[len(prefix) :].startswith("/"):
            return f"`{prefix}` must be followed by `/` or end the path"
    return None


def _scalar(setting: schema.Setting, op: Op):
    kind, v = setting.kind, op.value
    if kind == "bool":
        if v not in ("true", "false"):
            raise AdminError(f"{op.key}: true or false expected")
        return v == "true"
    if kind == "int":
        if not INT_RE.fullmatch(v):
            raise AdminError(f"{op.key}: a whole number expected")
        return int(v)
    if kind == "float":
        if not FLOAT_RE.fullmatch(v):
            raise AdminError(f"{op.key}: a number expected")
        return float(v)
    if kind in ("dict", "argv"):
        if kind == "argv" and v in ("", "null"):
            return None
        try:
            return json.loads(v)
        except ValueError:
            raise AdminError(f"{op.key}: JSON expected") from None
    return v  # str, choice, url, path (validated later by the schema)


def apply_ops(cfg: dict, ops: list[Op], defaults: dict | None = None) -> dict:
    """A copy of `cfg` (the overrides file) with the operations applied in order. List operations start from the value
    in `cfg`, else from `defaults` (the shipped config.json), because an override REPLACES a default list."""
    known = schema.by_key()
    result = cfg
    for op in ops:
        setting = known.get(op.key)
        if setting is None:
            raise AdminError(f"{op.key}: unknown setting")
        if setting.kind in LIST_KINDS:
            if op.action == "=":
                raise AdminError(f"{op.key}: a list changes only with += or -=")
            current = schema.get(result, op.key)
            if current is None and defaults is not None:
                current = schema.get(defaults, op.key)
            current = list(current or [])
            if op.action == "+=":
                if op.value in current:
                    raise AdminError(f"{op.key}: {op.value!r} is already present")
                current.append(op.value)
            else:
                if op.value not in current:
                    raise AdminError(f"{op.key}: {op.value!r} is not present")
                current.remove(op.value)
            result = schema.set_(result, op.key, current)
        else:
            if op.action != "=":
                raise AdminError(f"{op.key}: += and -= work on lists only")
            result = schema.set_(result, op.key, _scalar(setting, op))
    return result


def _check_config(cfg: dict) -> None:
    """Schema (with the ReDoS probe: the root file is later loaded without it) plus the path rules of the helper."""
    errors = schema.validate(cfg, probe=True)
    for s in schema.SETTINGS:
        if s.kind not in ("path", "path_list"):
            continue
        value = schema.get(cfg, s.key)
        for item in value if isinstance(value, list) else [value]:
            if isinstance(item, str) and item and (problem := _path_problem(item)):
                errors.append(f"{s.key}: {item!r}: {problem}")
    if errors:
        raise AdminError("invalid configuration: " + "; ".join(errors[:5]))


# --- files --------------------------------------------------------------------------------------------------


def _fsync_dir(path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _atomic_write(directory, name: str, data: bytes, mode: int) -> None:
    """Temp file in the same directory (O_EXCL, O_NOFOLLOW), fsync, rename over the target, fsync the directory."""
    tmp = os.path.join(directory, f".{name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        try:
            os.fchmod(fd, mode)
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, os.path.join(directory, name))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    _fsync_dir(directory)


def _ensure_dir(path, mode: int) -> None:
    """The directory exists, is real (no symlink), owned by SYSTEM_OWNER_UID and not writable by group/others."""
    try:
        os.mkdir(path, mode)
        os.chmod(path, mode)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        raise AdminError(f"{path}: not a directory")
    if st.st_uid != config.SYSTEM_OWNER_UID or st.st_mode & 0o022:
        raise AdminError(f"{path}: must be owned by root and not writable by group or others")


def _read_nofollow(path, limit: int, dir_fd: int | None = None) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AdminError(f"{path}: not a regular file")
        if st.st_size > limit:
            raise AdminError(f"{path}: larger than {limit} bytes")
        data = os.read(fd, limit + 1)
        while len(data) <= limit:
            more = os.read(fd, limit + 1 - len(data))
            if not more:
                break
            data += more
    finally:
        os.close(fd)
    if len(data) > limit:
        raise AdminError(f"{path}: larger than {limit} bytes")
    return data


@contextlib.contextmanager
def _locked():
    """Exclusive lock around read-modify-write; creates SYSTEM_DIR (0755) when needed."""
    _ensure_dir(config.SYSTEM_DIR, 0o755)
    fd = os.open(config.SYSTEM_DIR / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing releases the lock


def _json_bytes(data) -> bytes:
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _read_current() -> tuple[dict, bytes]:
    """The overrides file (and its raw bytes); `{}` when the system configuration does not exist yet."""
    path = config.SYSTEM_DIR / "config.json"
    try:
        os.lstat(path)
    except FileNotFoundError:
        return {}, b"{}\n"
    try:
        config._check_owner()
        raw = _read_nofollow(path, MAX_PROJECT_FILE)
        cfg = json.loads(raw.decode("utf-8"))
    except (ValueError, OSError) as e:
        raise AdminError(f"the existing system configuration is unreadable ({e})") from None
    if not isinstance(cfg, dict):
        raise AdminError("the existing system configuration is not a JSON object")
    return cfg, raw


def _history_dir():
    path = config.SYSTEM_DIR / "historia"
    _ensure_dir(path, 0o700)
    return path


def _new_id(directory) -> str:
    base = time.strftime("%Y%m%d-%H%M%S")
    candidate, n = base, 1
    while os.path.lexists(os.path.join(directory, f"{candidate}.json")):
        n += 1
        candidate = f"{base}-{n}"
    return candidate


def _log(directory, entry: dict) -> None:
    line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(os.path.join(directory, "dziennik.jsonl"), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


def _record(previous: bytes | None, description: str, ops: list[str], uid: int) -> str:
    """History: the previous content (when there is one) under a fresh id plus a journal line. Caller holds the lock."""
    directory = _history_dir()
    entry_id = _new_id(directory)
    if previous is not None:
        _atomic_write(directory, f"{entry_id}.json", previous, 0o600)
    _log(directory, {
        "id": entry_id, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "uid": uid,
        "description": description, "ops": ops,
    })  # fmt: skip
    return entry_id


def _write_config_locked(cfg: dict, description: str, ops: list[Op], uid: int, previous: bytes, current: dict) -> str:
    _check_config(cfg)
    if cfg == current:
        raise AdminError("no change: the configuration already has these values")
    entry_id = _record(previous, description, format_ops(ops), uid)
    _atomic_write(config.SYSTEM_DIR, "config.json", _json_bytes(cfg), 0o644)
    return entry_id


def write_config(cfg: dict, description: str, ops: list[Op], uid: int) -> str:
    """Validates and atomically replaces config.json with `cfg` (the history keeps the previous one); returns the id."""
    with _locked():
        current, previous = _read_current()
        return _write_config_locked(cfg, description, ops, uid, previous, current)


def set_config(ops: list[Op], description: str, uid: int) -> str:
    """Read-modify-write under one lock, so concurrent `set`s serialise."""
    if not ops:
        raise AdminError("nothing to set")
    defaults = json.loads(config.DEFAULT_CONFIG.read_text(encoding="utf-8"))
    with _locked():
        current, previous = _read_current()
        new = apply_ops(current, ops, defaults)
        return _write_config_locked(new, description, ops, uid, previous, current)


def restore(entry_id: str, uid: int) -> str:
    """config.json becomes the content saved in history entry `entry_id` (the state before that change)."""
    if not ID_RE.fullmatch(entry_id):
        raise AdminError(f"{entry_id!r}: not a history id")
    with _locked():
        try:
            raw = _read_nofollow(os.path.join(_history_dir(), f"{entry_id}.json"), MAX_PROJECT_FILE)
            saved = json.loads(raw.decode("utf-8"))
        except FileNotFoundError:
            raise AdminError(f"{entry_id}: no such history entry") from None
        except (ValueError, OSError) as e:
            raise AdminError(f"{entry_id}: unreadable ({e})") from None
        if not isinstance(saved, dict):
            raise AdminError(f"{entry_id}: not a JSON object")
        current, previous = _read_current()
        return _write_config_locked(saved, f"restore {entry_id}", [], uid, previous, current)


# --- projects -----------------------------------------------------------------------------------------------


def _snapshot_path(root: str):
    return config.SYSTEM_DIR / "projekty" / f"{project._key(root)}.json"


def _read_project_file(project_dir: str) -> tuple[str, dict]:
    """(canonical root, validated current project data). `.claude` and the file are opened without following symlinks."""
    root = os.path.realpath(project_dir)
    try:
        root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise AdminError(f"{project_dir}: cannot open the directory ({e.strerror})") from None
    try:
        try:
            claude_fd = os.open(".claude", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        except OSError as e:
            raise AdminError(f"{root}/.claude: not a plain directory ({e.strerror})") from None
        try:
            try:
                raw = _read_nofollow("piigate.json", MAX_PROJECT_FILE, dir_fd=claude_fd)
            except OSError as e:
                raise AdminError(f"{root}/.claude/piigate.json: cannot be read ({e.strerror}); symlinks are refused") from None
        finally:
            os.close(claude_fd)
    finally:
        os.close(root_fd)
    try:
        current = project.validate(json.loads(raw.decode("utf-8")), "project file")
    except (ValueError, FilterError) as e:
        raise AdminError(f"{e}") from None
    if patterns := [w["pattern"] for w in current["patterns"]]:
        if reason := schema.probe(patterns):
            raise AdminError(f"project file: {reason}")
    return root, current


def _read_snapshot(root: str) -> dict | None:
    try:
        raw = _read_nofollow(_snapshot_path(root), MAX_PROJECT_FILE)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise AdminError(f"the approved snapshot is unreadable ({e})") from None
    try:
        return project.validate(json.loads(raw.decode("utf-8"))["approved"], "approved snapshot")
    except (ValueError, KeyError, TypeError, FilterError):
        raise AdminError("the approved snapshot is corrupt") from None


def _entries(data: dict) -> set[tuple[str, str]]:
    found = {(f, v) for f in project.LIST_FIELDS for v in data.get(f, [])}
    found |= {("patterns", f"{w['label']}:{w['pattern']}") for w in data.get("patterns", [])}
    if data.get("consent", True) is False:
        found.add(("consent", "false"))
    return found


def _diff(snapshot: dict, current: dict) -> list[str]:
    """Differences in the Op syntax: `<field>-=<value>` gone from the snapshot, `<field>+=<value>` added."""
    old, new = _entries(snapshot), _entries(current)
    return sorted([f"{f}-={v}" for f, v in old - new] + [f"{f}+={v}" for f, v in new - old])


def _is_removal(item: str) -> bool:
    """`field-=value` (the field name has no `+`, `-` or `=`, so the first of them tells)."""
    return re.match(r"[a-z_]+-=", item) is not None


def _write_snapshot(root: str, current: dict) -> None:
    directory = config.SYSTEM_DIR / "projekty"
    _ensure_dir(directory, 0o755)
    data = json.dumps({"path": root, "approved": current}, ensure_ascii=False, indent=1).encode("utf-8")
    _atomic_write(directory, f"{project._key(root)}.json", data, 0o644)


def project_add(project_dir: str, uid: int = 0) -> None:
    """The project file becomes (part of) the approved snapshot — additions only; a removal or change is refused."""
    root, current = _read_project_file(project_dir)
    with _locked():
        snapshot = _read_snapshot(root)
        diff = _diff(snapshot or project.validate({}, "empty"), current)
        if removed := [d for d in diff if _is_removal(d)]:
            raise AdminError("refused: the file removes or changes approved entries (a human must approve): " + "; ".join(removed[:5]))
        if snapshot is not None and not diff:
            return
        _write_snapshot(root, current)
        _log(_history_dir(), {
            "id": _new_id(_history_dir()), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "uid": uid,
            "description": f"project-add {root}", "ops": diff,
        })  # fmt: skip


def project_approve(project_dir: str, expected: list[str], uid: int = 0) -> None:
    """The current project file becomes the snapshot (removals take effect) — only when `expected` is the exact diff."""
    root, current = _read_project_file(project_dir)
    with _locked():
        snapshot = _read_snapshot(root)
        if snapshot is None:
            raise AdminError("no approved snapshot for this project (use project-add)")
        diff = _diff(snapshot, current)
        if not diff:
            raise AdminError("nothing to approve: the file equals the snapshot")
        for item in diff:
            _printable(item, "difference")
        if sorted(expected) != diff:
            raise AdminError("refused: the described changes differ from the actual ones; the file may have changed")
        _write_snapshot(root, current)
        _log(_history_dir(), {
            "id": _new_id(_history_dir()), "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "uid": uid,
            "description": f"project-approve {root}", "ops": diff,
        })  # fmt: skip


# --- command line -------------------------------------------------------------------------------------------


def caller_uid(var: str) -> int:
    """uid of the human behind sudo / pkexec; refuses anything that is not a plain non-negative integer."""
    raw = os.environ.get(var, "")
    if not re.fullmatch(r"\d{1,10}", raw):
        raise AdminError(f"{var} is not set to a user id (run through sudo/pkexec)")
    return int(raw)


def _split_description(args: list[str]) -> tuple[list[str], str]:
    rest, description, i = [], "", 0
    while i < len(args):
        if args[i] == "--opis":
            if i + 1 >= len(args):
                raise AdminError("--opis needs a text")
            description = args[i + 1]
            i += 2
        else:
            rest.append(args[i])
            i += 1
    if len(description) > MAX_DESCRIPTION:
        raise AdminError(f"--opis: longer than {MAX_DESCRIPTION} characters")
    _printable(description, "--opis")
    return rest, description


def history() -> int:
    try:
        with open(config.SYSTEM_DIR / "historia" / "dziennik.jsonl", encoding="utf-8") as f:
            sys.stdout.write(f.read())
    except FileNotFoundError:
        return 0
    except PermissionError:
        print("piigate-admin: the history is readable by root only — run it through sudo", file=sys.stderr)
        return 1
    return 0


def _run(argv: list[str]) -> int:
    if not argv:
        raise AdminError("usage: piigate-admin set|restore|project-add|project-approve|history …")
    command, args = argv[0], argv[1:]
    if command == "history":
        return history()
    if os.geteuid() != 0:
        raise AdminError("must run as root (through sudo)")
    if command == "set":
        rest, description = _split_description(args)
        ops = parse_ops(rest)
        entry = set_config(ops, description, caller_uid("SUDO_UID"))
        print(f"ok {entry}")
    elif command == "restore":
        rest, description = _split_description(args)
        if len(rest) != 1:
            raise AdminError("usage: restore <id>")
        print(f"ok {restore(rest[0], caller_uid('SUDO_UID'))}")
    elif command == "project-add":
        if len(args) != 1:
            raise AdminError("usage: project-add <dir>")
        project_add(args[0], caller_uid("PKEXEC_UID"))
        print("ok")
    elif command == "project-approve":
        if len(args) < 2:
            raise AdminError("usage: project-approve <dir> <expected change>…")
        project_approve(args[0], args[1:], caller_uid("SUDO_UID"))
        print("ok")
    else:
        raise AdminError(f"{command}: unknown command")
    return 0


def main(argv: list[str]) -> int:
    try:
        if sum(len(a.encode("utf-8", "surrogateescape")) for a in argv) > MAX_ARGV_BYTES:
            raise AdminError("arguments longer than 64 KiB")
        return _run(argv)
    except AdminError as e:
        print(f"piigate-admin: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"piigate-admin: I/O error: {e.strerror or type(e).__name__}", file=sys.stderr)
        return 1
