"""piigate-admin: the root helper — the ONLY writer of the system configuration (`config.SYSTEM_DIR`, /etc/piigate).

It runs as root (`sudo -A …`; the askpass dialog shows the whole argv, so what the human sees is exactly what gets
written). It trusts nothing from the caller: operations come only from argv (no stdin), settings are checked against the
schema, and the only user file it reads is a project's `.claude/piigate.json` (opened with O_NOFOLLOW). Threat model: an
agent on the same Unix account can call it too, write any user file, plant symlinks and race changes.

Commands (exit 0 ok, 1 refused or failed, 2 usage):

    set <key>=<value> | <list>+=<item> | <list>-=<item> … [--opis <text>]
    restore <id> <expected> … [--opis <text>]
    project-add <dir>                        (via pkexec: PKEXEC_UID only, who must own the directory, .claude and
                                              the file; additions only, otherwise refused)
    project-approve <dir> <expected> …       (via sudo: SUDO_UID only)
    history                                  (prints both journals; via sudo)

`project-approve` `<expected>` is the human-visible description of the difference between the approved snapshot and
the current project file: one argv item per entry, in the Op syntax `<field>-=<value>` for an entry that is gone
and `<field>+=<value>` for one that was added. Fields: sensitive_columns, directories, tables, extensions (value =
the string), patterns (value = `LABEL:pattern`), consent (value = `true`/`false`). The set of items must equal the
actual difference exactly — otherwise nothing is written (the file changed after the dialog was shown, or the caller
lied). A difference containing control characters is refused: the dialog could not show it faithfully.

`restore` `<expected>` is the diff from the CURRENT configuration to the restored one, in the Op syntax, compared on
EFFECTIVE values (override, else the shipped default): a scalar that changes is `key=<new effective value>` (booleans
true/false, numbers as JSON, strings literally, dict/argv as compact sorted JSON, `null`); an override that disappears
shows as `key=<shipped default>`; list items that go are `key-=item`, items that come are `key+=item`. Order does not
matter; an empty diff or any mismatch refuses. Project entries in the journal cannot be restored.

Every journal id is unique (reserved as `historia/<id>.json` with O_EXCL; project entries leave an empty marker file).
Every free-text value (argv values, --opis, paths, JSON strings) passes `_printable`: the dialog must not be spoofable.

Layout under SYSTEM_DIR: `config.json` (0644, overrides only), `projekty/<key>.json` (0644, snapshots),
`historia/<YYYYmmdd-HHMMSS>[-N].json` (0644, the configuration as it was BEFORE the change) and `historia/dziennik.jsonl`
(0644, one JSON line per config change, with the sha256 of the written config.json) and `historia/projekty.jsonl` (project-add/approve, ids `p-…`, own rotation). SYSTEM_DIR is 0755, `projekty/` 0755, `historia/` 0755 (the user reads the journals and the saved configurations without a password: they are old versions of the world-readable config.json). A lock file serialises writers.
"""

import contextlib
import fcntl
import hashlib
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

MAX_ARGV_BYTES = 8 * 1024
MAX_OPS = 24
MAX_FILE = 1024 * 1024  # config, snapshots, history entries (root-written)
MAX_PROJECT_FILE = project.MAX_FILE_SIZE  # a user-written project file
MAX_LIST_ENTRIES = project.MAX_LIST_ENTRIES
MAX_PROJECTS = 500
MAX_JOURNAL = 1024 * 1024
MAX_DESCRIPTION = 300
KEY_RE = re.compile(r"[A-Za-z0-9_.]+", re.ASCII)
ID_RE = re.compile(r"\d{8}-\d{6}(?:-\d+)?", re.ASCII)
UID_RE = re.compile(r"\d{1,10}", re.ASCII)
ACTIONS = ("=", "+=", "-=")
LIST_KINDS = ("path_list", "str_list", "regex_list")
INT_RE = re.compile(r"-?\d{1,18}", re.ASCII)
FLOAT_RE = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?", re.ASCII)
BAD_CATEGORIES = frozenset({"Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp", "Mn", "Me"})
BAD_CHARS = frozenset("\u115f\u1160\u3164\uffa0\u2800")


class AdminError(Exception):
    """A refusal with a human-readable reason (exit 1); nothing was written."""


@dataclass(frozen=True)
class Op:
    key: str
    action: str  # "=" | "+=" | "-="
    value: str


# --- argv -> operations -------------------------------------------------------------------------------------


def _printable(text: str, what: str) -> None:
    """The dialog must show exactly what is written: no control, format, private, unassigned, line-separator or combining
    characters, no space but U+0020, no blank-looking letters, NFC only, no outer whitespace, no Latin mixed with
    Cyrillic or Greek letters."""
    if unicodedata.normalize("NFC", text) != text:
        raise AdminError(f"{what}: not in Unicode normal form NFC")
    if text != text.strip():
        raise AdminError(f"{what}: leading or trailing whitespace is not allowed")
    scripts = set()
    for ch in text:
        cat = unicodedata.category(ch)
        if cat in BAD_CATEGORIES or ch in BAD_CHARS or (cat == "Zs" and ch != " "):
            raise AdminError(f"{what}: control, invisible or combining character U+{ord(ch):04X} is not allowed")
        if ch.isalpha():
            name = unicodedata.name(ch, "")
            scripts.update(sc for sc in ("LATIN", "CYRILLIC", "GREEK") if name.startswith(sc))
    if "LATIN" in scripts and len(scripts) > 1:
        raise AdminError(f"{what}: Latin letters mixed with Cyrillic or Greek ones")


def _printable_json(value, what: str) -> None:
    if isinstance(value, str):
        _printable(value, what)
    elif isinstance(value, list):
        for item in value:
            _printable_json(item, what)
    elif isinstance(value, dict):
        for k, v in value.items():
            _printable(k, what)
            _printable_json(v, what)


def parse_ops(args: list[str]) -> list[Op]:
    """Splits every argument at the FIRST `=` (a `+`/`-` right before it makes the action `+=` / `-=`); the value is
    taken literally (spaces, `=`, Polish letters stay as they are)."""
    if len(args) > MAX_OPS:
        raise AdminError(f"at most {MAX_OPS} operations per call")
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
    if kind in ("dict", "argv", "tool_list"):
        if kind == "argv" and v in ("", "null"):
            return None
        try:
            value = json.loads(v)
        except (ValueError, RecursionError):
            raise AdminError(f"{op.key}: JSON expected") from None
        _printable_json(value, op.key)
        return value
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


def _read_nofollow(path, limit: int, dir_fd: int | None = None, owner: int | None = None) -> bytes:
    """`owner`: when given, the opened file must belong to this uid (fstat on the descriptor, not the name)."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)  # NONBLOCK: a FIFO must not hang root
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AdminError(f"{path}: not a regular file")
        _require_owner(st, owner, path)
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
        raw = _read_nofollow(path, MAX_FILE)
        cfg = json.loads(raw.decode("utf-8"))
    except (ValueError, OSError) as e:
        raise AdminError(f"the existing system configuration is unreadable ({e})") from None
    if not isinstance(cfg, dict):
        raise AdminError("the existing system configuration is not a JSON object")
    return cfg, raw


def _history_dir():
    """The history directory is world-readable (0755): the user's `status` and settings window read the journal without a
    password; so are the saved configurations inside (0644, old versions of the world-readable config.json). An older 0700
    install and older 0600 copies are repaired on every call."""
    path = config.SYSTEM_DIR / "historia"
    _ensure_dir(path, 0o755)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchmod(fd, 0o755)
    finally:
        os.close(fd)
    try:
        names = os.listdir(path)
    except OSError:
        return path
    for name in names:
        if not name.endswith(".json") or not ID_RE.fullmatch(name[:-5]):
            continue
        try:  # a failing repair of an old copy must never block set/restore
            fd = os.open(os.path.join(path, name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                st = os.fstat(fd)
                if stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) != 0o644:
                    os.fchmod(fd, 0o644)
            finally:
                os.close(fd)
        except OSError:
            continue
    return path


def _reserve_id(directory) -> str:
    """A journal id nobody else has: `<id>.json` is created with O_EXCL (empty — a marker — until a saved configuration
    replaces it)."""
    base = time.strftime("%Y%m%d-%H%M%S")
    candidate, n = base, 1
    while True:
        try:
            os.close(os.open(os.path.join(directory, f"{candidate}.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644))
            return candidate
        except FileExistsError:
            n += 1
            candidate = f"{base}-{n}"


def _log(directory, entry: dict, name: str = "dziennik") -> None:
    line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")
    path = os.path.join(directory, f"{name}.jsonl")
    try:
        if os.lstat(path).st_size > MAX_JOURNAL:
            os.replace(path, os.path.join(directory, f"{name}.1.jsonl"))  # one older generation
            os.chmod(os.path.join(directory, f"{name}.1.jsonl"), 0o644)
    except FileNotFoundError:
        pass
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(fd, 0o644)  # world-readable: the journal holds no secrets and the user reads it without a password
        os.write(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)


def _record(previous: bytes | None, description: str, ops: list[str], uid: int, extra: dict | None = None) -> str:
    """History: the previous content (when there is one) under a fresh id plus a journal line. Caller holds the lock."""
    directory = _history_dir()
    entry_id = _reserve_id(directory)
    if previous is not None:
        _atomic_write(directory, f"{entry_id}.json", previous, 0o644)
    _log(directory, {
        "id": entry_id, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "uid": uid,
        "description": description, "ops": ops, **(extra or {}),
    })  # fmt: skip
    return entry_id


def _write_config_locked(cfg: dict, description: str, ops: list[str], uid: int, previous: bytes, current: dict,
                         extra: dict | None = None) -> str:
    _check_config(cfg)
    if cfg == current:
        raise AdminError("no change: the configuration already has these values")
    data = _json_bytes(cfg)
    entry_id = _record(previous, description, ops, uid, {**(extra or {}), "sha256": hashlib.sha256(data).hexdigest()})
    _atomic_write(config.SYSTEM_DIR, "config.json", data, 0o644)
    return entry_id


def write_config(cfg: dict, description: str, ops: list[Op], uid: int) -> str:
    """Validates and atomically replaces config.json with `cfg` (the history keeps the previous one); returns the id."""
    with _locked():
        current, previous = _read_current()
        return _write_config_locked(cfg, description, format_ops(ops), uid, previous, current)


def _require_installed() -> None:
    """`set` and `restore` never create the system configuration: that file is what switches system mode on, and only
    the installer (which first migrates the user's snapshots) writes it."""
    try:
        os.lstat(config.SYSTEM_DIR / "config.json")
    except FileNotFoundError:
        raise AdminError("system mode is not installed — run the piigate installer") from None


def set_config(ops: list[Op], description: str, uid: int) -> str:
    """Read-modify-write under one lock, so concurrent `set`s serialise. The journal keeps the full resulting list of
    every list key touched (a list change starts from the shipped default, so the dialog's one item is not the whole)."""
    if not ops:
        raise AdminError("nothing to set")
    _require_installed()
    defaults = json.loads(config.DEFAULT_CONFIG.read_text(encoding="utf-8"))
    with _locked():
        current, previous = _read_current()
        new = apply_ops(current, ops, defaults)
        touched = {op.key: schema.get(new, op.key) for op in ops if op.action != "="}
        return _write_config_locked(new, description, format_ops(ops), uid, previous, current, {"result": touched} if touched else None)


def _lookup(cfg: dict, key: str) -> tuple[bool, object]:
    node: object = cfg
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return False, None
        node = node[part]
    return True, node


def _fmt(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def config_diff(current: dict, target: dict, defaults: dict) -> list[str]:
    """Op-syntax difference of the EFFECTIVE values (override, else shipped default) from `current` to `target`."""
    out = []
    for s in schema.SETTINGS:
        have_c, cur = _lookup(current, s.key)
        have_t, tgt = _lookup(target, s.key)
        _, dflt = _lookup(defaults, s.key)
        eff_c, eff_t = (cur if have_c else dflt), (tgt if have_t else dflt)
        if s.kind in LIST_KINDS:
            a, b = list(eff_c or []), list(eff_t or [])
            out += [f"{s.key}-={x}" for x in a if x not in b] + [f"{s.key}+={x}" for x in b if x not in a]
        elif json.dumps(eff_c, sort_keys=True) != json.dumps(eff_t, sort_keys=True):
            out.append(f"{s.key}={_fmt(eff_t)}")
    return sorted(out)


def restore(entry_id: str, expected: list[str], uid: int, description: str = "") -> str:
    """config.json becomes the content saved in history entry `entry_id` (the state before that change) — only when
    `expected` is exactly the diff from the current configuration (see the module docstring)."""
    if entry_id.startswith("p-"):
        raise AdminError(f"{entry_id}: a project entry — it saved no configuration, nothing to restore")
    if not ID_RE.fullmatch(entry_id):
        raise AdminError(f"{entry_id!r}: not a history id")
    _require_installed()
    defaults = json.loads(config.DEFAULT_CONFIG.read_text(encoding="utf-8"))
    with _locked():
        try:
            raw = _read_nofollow(os.path.join(_history_dir(), f"{entry_id}.json"), MAX_FILE)
        except FileNotFoundError:
            raise AdminError(f"{entry_id}: no such history entry") from None
        except OSError as e:
            raise AdminError(f"{entry_id}: unreadable ({e})") from None
        if not raw:
            raise AdminError(f"{entry_id}: empty history entry")
        try:
            saved = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            raise AdminError(f"{entry_id}: unreadable") from None
        if not isinstance(saved, dict):
            raise AdminError(f"{entry_id}: not a JSON object")
        current, previous = _read_current()
        _check_config(saved)
        diff = config_diff(current, saved, defaults)
        if not diff:
            raise AdminError("nothing to restore: the entry has the same effective values as the current configuration")
        for item in diff:
            _printable(item, "difference")
        if sorted(expected) != diff:
            raise AdminError("refused: the described changes differ from the actual ones (the configuration changed?)")
        return _write_config_locked(saved, description or f"restore {entry_id}", diff, uid, previous, current, {"restored": entry_id})


# --- projects -----------------------------------------------------------------------------------------------


def _snapshot_path(root: str):
    return config.SYSTEM_DIR / "projekty" / f"{project._key(root)}.json"


def _canonical(project_dir: str) -> str:
    """The directory must be given in its canonical form: absolute, no symlink, no `..`, nothing the dialog could hide."""
    if not os.path.isabs(project_dir):
        raise AdminError(f"{project_dir!r}: an absolute path is required")
    real = os.path.realpath(project_dir)
    if real != project_dir:
        raise AdminError(f"{project_dir!r}: not canonical — use {real}")
    _printable(project_dir, "project directory")
    return real


def _open_dir_chain(root: str) -> int:
    """Opens `root` component by component (O_DIRECTORY | O_NOFOLLOW from `/`): no symlink swap can redirect it."""
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in root.split("/")[1:]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _require_owner(st: os.stat_result, owner: int | None, path) -> None:
    if owner is not None and st.st_uid != owner:
        raise AdminError(f"{path}: not owned by the caller (uid {owner}) — refused")


def _read_project_file(project_dir: str, owner: int | None = None) -> tuple[str, dict]:
    """(canonical root, validated current project data). Every component is opened without following symlinks.
    `owner` (project-add, the passwordless pkexec path): the project directory, `.claude` and the file must belong to
    this uid — checked with fstat on the opened descriptors, so root never reads another user's project for them."""
    root = _canonical(project_dir)
    try:
        root_fd = _open_dir_chain(root)
    except OSError as e:
        raise AdminError(f"{root}: cannot open the directory ({e.strerror})") from None
    try:
        _require_owner(os.fstat(root_fd), owner, root)
        try:
            claude_fd = os.open(".claude", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root_fd)
        except OSError as e:
            raise AdminError(f"{root}/.claude: not a plain directory ({e.strerror})") from None
        try:
            _require_owner(os.fstat(claude_fd), owner, f"{root}/.claude")
            try:
                raw = _read_nofollow("piigate.json", MAX_PROJECT_FILE, dir_fd=claude_fd, owner=owner)
            except OSError as e:
                raise AdminError(f"{root}/.claude/piigate.json: cannot be read ({e.strerror}); symlinks are refused") from None
        finally:
            os.close(claude_fd)
    finally:
        os.close(root_fd)
    try:
        current = project.validate(json.loads(raw.decode("utf-8")), "project file")
    except (ValueError, FilterError, RecursionError) as e:
        raise AdminError(f"{e}") from None
    for field in project.LIST_FIELDS:
        if len(current[field]) > MAX_LIST_ENTRIES:
            raise AdminError(f"project file: `{field}` has more than {MAX_LIST_ENTRIES} entries")
    if patterns := [w["pattern"] for w in current["patterns"]]:
        if reason := schema.probe(patterns):
            raise AdminError(f"project file: {reason}")
    return root, current


def _read_snapshot(root: str) -> dict | None:
    try:
        raw = _read_nofollow(_snapshot_path(root), MAX_FILE)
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


def snapshot_diff(snapshot: dict, current: dict) -> list[str]:
    """Differences in the Op syntax: `<field>-=<value>` gone from the snapshot, `<field>+=<value>` added."""
    old, new = _entries(snapshot), _entries(current)
    return sorted([f"{f}-={v}" for f, v in old - new] + [f"{f}+={v}" for f, v in new - old])


_diff = snapshot_diff  # the CLI shows exactly what the helper will compare against


def _is_removal(item: str) -> bool:
    """`field-=value` (the field name has no `+`, `-` or `=`, so the first of them tells)."""
    return re.match(r"[a-z_]+-=", item) is not None


def _write_snapshot(root: str, current: dict) -> None:
    directory = config.SYSTEM_DIR / "projekty"
    _ensure_dir(directory, 0o755)
    data = json.dumps({"path": root, "approved": current}, ensure_ascii=False, indent=1).encode("utf-8")
    _atomic_write(directory, f"{project._key(root)}.json", data, 0o644)


def _project_entry(uid: int, description: str, ops: list[str], extra: dict | None = None) -> None:
    """Project entries live in their own journal (projekty.jsonl, own rotation): passwordless project-add traffic can
    never push password-gated entries out of dziennik.jsonl. Ids `p-<time>[-N]`; N makes them unique among the ids
    still in the project journal (current and one older generation) — no marker files."""
    directory = _history_dir()
    base = "p-" + time.strftime("%Y%m%d-%H%M%S")
    used = set()
    for name in ("projekty.1.jsonl", "projekty.jsonl"):
        try:
            with open(os.path.join(directory, name), encoding="utf-8") as f:
                used.update(json.loads(line).get("id") for line in f if line.strip())
        except (FileNotFoundError, ValueError):
            pass
    entry_id, n = base, 1
    while entry_id in used:
        n += 1
        entry_id = f"{base}-{n}"
    _log(directory, {
        "id": entry_id, "time": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "uid": uid,
        "description": description, "ops": ops, **(extra or {}),
    }, "projekty")  # fmt: skip


def _project_count() -> int:
    try:
        return sum(1 for n in os.listdir(config.SYSTEM_DIR / "projekty") if n.endswith(".json"))
    except FileNotFoundError:
        return 0


def project_add(project_dir: str, uid: int = 0) -> None:
    """The project file becomes (part of) the approved snapshot — additions only; a removal or change is refused. It runs
    without a password, so the journal gets only counts per field and a digest of the added entries."""
    _require_installed()
    root, current = _read_project_file(project_dir, owner=uid)
    with _locked():
        snapshot = _read_snapshot(root)
        if snapshot is None and _project_count() >= MAX_PROJECTS:
            raise AdminError(f"refused: already {MAX_PROJECTS} projects")
        diff = snapshot_diff(snapshot or project.validate({}, "empty"), current)
        if removed := [d for d in diff if _is_removal(d)]:
            raise AdminError("refused: the file removes or changes approved entries (a human must approve): " + "; ".join(removed[:5]))
        if snapshot is not None and not diff:
            return
        _write_snapshot(root, current)
        counts: dict[str, int] = {}
        for item in diff:
            field = item.split("+=", 1)[0]
            counts[field] = counts.get(field, 0) + 1
        digest = hashlib.sha256("\n".join(diff).encode("utf-8")).hexdigest()
        _project_entry(uid, f"project-add {root}", [], {"added": counts, "sha256": digest})


def project_approve(project_dir: str, expected: list[str], uid: int = 0) -> None:
    """The current project file becomes the snapshot (removals take effect) — only when `expected` is the exact diff."""
    _require_installed()
    root, current = _read_project_file(project_dir)
    with _locked():
        snapshot = _read_snapshot(root)
        if snapshot is None:
            raise AdminError("no approved snapshot for this project (use project-add)")
        diff = snapshot_diff(snapshot, current)
        if not diff:
            raise AdminError("nothing to approve: the file equals the snapshot")
        for item in diff:
            _printable(item, "difference")
        if sorted(expected) != diff:
            raise AdminError("refused: the described changes differ from the actual ones; the file may have changed")
        _write_snapshot(root, current)
        _project_entry(uid, f"project-approve {root}", diff)


# --- command line -------------------------------------------------------------------------------------------


def env_get(name: str) -> str | None:
    return os.environ.get(name)


def caller_uid(var: str) -> int:
    """uid of the human behind sudo / pkexec; refuses anything that is not a plain non-negative integer."""
    raw = env_get(var) or ""
    if not UID_RE.fullmatch(raw):
        raise AdminError(f"{var} is not set to a user id (run through sudo/pkexec)")
    return int(raw)


def _caller_for(command: str) -> int:
    """polkit's allow_active action would let `pkexec piigate-admin set …` run without a password: pkexec may only
    ever start `project-add`, and sudo may start everything but that."""
    via_pkexec, via_sudo = env_get("PKEXEC_UID") is not None, env_get("SUDO_UID") is not None
    if command == "project-add":
        if via_sudo:
            raise AdminError("project-add runs through pkexec only")
        return caller_uid("PKEXEC_UID")
    if via_pkexec:
        raise AdminError(f"{command} runs through sudo only (not pkexec)")
    return caller_uid("SUDO_UID")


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
    base = config.SYSTEM_DIR / "historia"
    try:
        for name in ("dziennik.1.jsonl", "dziennik.jsonl", "projekty.1.jsonl", "projekty.jsonl"):  # config entries first
            try:
                with open(base / name, encoding="utf-8") as f:
                    sys.stdout.write(f.read())
            except FileNotFoundError:
                continue
    except PermissionError:
        print("piigate-admin: the history is readable by root only — run it through sudo", file=sys.stderr)
        return 1
    return 0


def _run(argv: list[str]) -> int:
    if not argv:
        raise AdminError("usage: piigate-admin set|restore|project-add|project-approve|history …")
    command, args = argv[0], argv[1:]
    if env_get("PKEXEC_UID") is not None and command != "project-add":
        raise AdminError(f"{command} runs through sudo only (not pkexec)")  # polkit's action is passwordless
    if command == "history":
        if os.geteuid() == 0:
            caller_uid("SUDO_UID")
        return history()
    if os.geteuid() != 0:
        raise AdminError("must run as root (through sudo)")
    if command not in ("set", "restore", "project-add", "project-approve"):
        raise AdminError(f"{command}: unknown command")
    uid = _caller_for(command)
    if command == "set":
        rest, description = _split_description(args)
        print(f"ok {set_config(parse_ops(rest), description, uid)}")
    elif command == "restore":
        rest, description = _split_description(args)
        if len(rest) < 2 or len(rest) > MAX_OPS + 1:
            raise AdminError("usage: restore <id> <expected change>… [--opis <text>]")
        print(f"ok {restore(rest[0], rest[1:], uid, description)}")
    elif command == "project-add":
        if len(args) != 1:
            raise AdminError("usage: project-add <dir>")
        project_add(args[0], uid)
        print("ok")
    else:
        if not 2 <= len(args) <= MAX_OPS + 1:
            raise AdminError("usage: project-approve <dir> <expected change>…")
        project_approve(args[0], args[1:], uid)
        print("ok")
    return 0


def main(argv: list[str]) -> int:
    try:
        if sum(len(a.encode("utf-8", "surrogateescape")) for a in argv) > MAX_ARGV_BYTES:
            raise AdminError(f"arguments longer than {MAX_ARGV_BYTES // 1024} KiB")
        return _run(argv)
    except AdminError as e:
        print(f"piigate-admin: {e}", file=sys.stderr)
        return 1
    except (RecursionError, MemoryError):
        print("piigate-admin: input too deeply nested or too large", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"piigate-admin: I/O error: {e.strerror or type(e).__name__}", file=sys.stderr)
        return 1
