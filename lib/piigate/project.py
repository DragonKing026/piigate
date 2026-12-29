"""Project filters: `.claude/piigate.json` in the project repo — knowledge about its data, tightening only.

The file is looked up in the nearest ancestor of the working directory (up to the home directory). The allowed
fields (`FIELDS`) only add protection: patterns with their own labels, columns and tables with personal data,
sensitive directories and extensions. A field outside the list (e.g. `exempt_directories`, `plain_words`,
`plain_columns`) makes the file invalid — exceptions are changed only by a human in the global configuration. The
file holds patterns, not values (a list of real surnames in the repo = personal data).

Removing an entry would also loosen protection, and the model can edit the file — so the filter keeps an approved
snapshot in its (protected) data directory and applies the UNION of the snapshot and the current file. A file that
only adds entries becomes the new snapshot by itself; removing or changing an entry is approved by a human
(`piigate project approve` in their own terminal).

Invalid file (JSON, a loosening field, a bad or expensive pattern) → `cfg["project"]["error"]`: the gate then denies
everything in the project except reading and editing the file itself, and the `piigate` CLI and the MCP server
refuse every operation (deny by default).
"""

import hashlib
import json
import os
import re
import stat
import subprocess
from pathlib import Path

from . import FilterError, config, rules
from .rules import Fragment
from .schema import probe as _probe
from .schema import safe_pattern as _safe_tree

FILE = Path(".claude") / "piigate.json"
FIELDS = {"_description", "patterns", "sensitive_columns", "directories", "tables", "extensions", "consent"}
LIST_FIELDS = ("sensitive_columns", "directories", "tables", "extensions")
MAX_PATTERNS, MAX_LENGTH = 50, 200
LABEL_RE = re.compile(r"[A-Z][A-Z_]{0,28}[A-Z]")  # like pseudonyms in the map: LABEL_3
NAME_RE = re.compile(r"[\w$.-]{1,64}")  # column, table
EXTENSION_RE = re.compile(r"\.[\w-]{1,15}")
MAX_FILE_SIZE = 64 * 1024


def _key(root: str) -> str:
    return hashlib.sha256(root.encode()).hexdigest()[:16]


ADMIN = "/opt/piigate/current/bin/piigate-admin"
PKEXEC = "/usr/bin/pkexec"
HELPER = "/usr/local/libexec/piigate/project-add"  # root-owned wrapper the polkit action names; it execs `ADMIN project-add`
ADD_TIMEOUT_S = 3
ADMIN_OWNER_UID = 0
MAX_LIST_ENTRIES = 200  # shared with piigate-admin: a file the helper would refuse is invalid for the gate too


def cache_dir() -> Path:
    """The user's cache of the filter (`verified.json`, markers); never holds approved snapshots in system mode."""
    return config.data_dir() / "projects"


def snapshot_files() -> list[Path]:
    """All approved snapshots (system mode: only the root-owned ones; a snapshot in the user's cache is never read)."""
    return list(snapshot_dir().glob("*.json"))


def snapshot_dir() -> Path:
    """Approved snapshots. System mode: root-owned `/etc/piigate/projekty` (written only by `piigate-admin`)."""
    if config.system_mode():
        return config.SYSTEM_DIR / "projekty"
    return cache_dir()


def _snapshot_file(root: str) -> Path:
    return snapshot_dir() / f"{_key(root)}.json"


def find_all(cwd: str | None) -> list[str]:
    """Every project directory from `cwd` up to (excluding) the home directory and `/`: a folder with
    `.claude/piigate.json` or an approved snapshot. One walk, no subprocess."""
    if not cwd:
        return []
    p = Path(os.path.realpath(cwd))
    home_dir = Path(config.home_dir())
    found = []
    for folder in (p, *p.parents):
        if folder == home_dir or folder == Path("/"):
            break
        if (folder / FILE).is_file() or _snapshot_file(str(folder)).is_file():
            found.append(str(folder))
    return found


def find(cwd: str | None) -> str | None:
    """Project directory: the nearest ancestor with `.claude/piigate.json` or with an approved snapshot (file deleted)."""
    if not cwd:
        return None
    p = Path(os.path.realpath(cwd))
    home_dir = Path(config.home_dir())
    for folder in (p, *p.parents):
        if folder == home_dir or folder == Path("/"):
            break
        if (folder / FILE).is_file() or _snapshot_file(str(folder)).is_file():
            return str(folder)
    return None


# --- validation -----------------------------------------------------------------------------------


def validate(data, source: str) -> dict:
    """Project file dict → canonical form (sorted lists); FilterError on anything suspicious."""
    if not isinstance(data, dict):
        raise FilterError(f"{source}: a JSON object expected")
    complement_chars = sorted(set(data) - FIELDS)
    if complement_chars:
        raise FilterError(
            f"{source}: fields {', '.join(complement_chars)} not allowed — a project file can only tighten protection "
            f"(allowed: {', '.join(sorted(FIELDS - {'_description'}))}); exceptions only in the human's global configuration"
        )
    result: dict = {k: [] for k in ("patterns", *LIST_FIELDS)}
    result["consent"] = data.get("consent", True)
    if not isinstance(result["consent"], bool):
        raise FilterError(f"{source}: `consent` — true or false (false turns off asking the human in this project)")
    patterns = data.get("patterns", [])
    if not isinstance(patterns, list) or len(patterns) > MAX_PATTERNS:
        raise FilterError(f"{source}: `patterns` — a list of up to {MAX_PATTERNS} items")
    for i, w in enumerate(patterns, 1):
        if not isinstance(w, dict) or set(w) - {"pattern", "label", "description"}:
            raise FilterError(f"{source}: pattern {i} — an object with the fields pattern, label, description")
        pat, lbl = w.get("pattern"), w.get("label")
        if not isinstance(pat, str) or not pat or len(pat) > MAX_LENGTH:
            raise FilterError(f"{source}: pattern {i} — a string of 1–{MAX_LENGTH} characters")
        if not isinstance(lbl, str) or not LABEL_RE.fullmatch(lbl):
            raise FilterError(f"{source}: pattern {i} — label in CAPITALS and _ (2–30 characters), e.g. PATIENT_ID")
        try:
            r = re.compile(pat)
        except re.error as e:
            raise FilterError(f"{source}: pattern {i} — syntax error ({e.msg})") from None
        if r.search(""):
            raise FilterError(f"{source}: pattern {i} matches the empty string")
        if reason := _safe_tree(pat):
            raise FilterError(f"{source}: pattern {i} — {reason}")
        result["patterns"].append({"pattern": pat, "label": lbl})
    for field_name in LIST_FIELDS:
        values = data.get(field_name, [])
        if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
            raise FilterError(f"{source}: `{field_name}` — a list of strings")
        for v in values:
            if field_name in ("sensitive_columns", "tables") and not NAME_RE.fullmatch(v):
                raise FilterError(f"{source}: `{field_name}` — name {v!r} outside [A-Za-z0-9_$.-]")
            if field_name == "extensions" and not EXTENSION_RE.fullmatch(v):
                raise FilterError(f"{source}: `extensions` — the form .ext")
        result[field_name] = sorted(set(values))
    result["patterns"] = sorted({(w["pattern"], w["label"]) for w in result["patterns"]})
    result["patterns"] = [{"pattern": w, "label": e} for w, e in result["patterns"]]
    return result


def total(a: dict, b: dict) -> dict:
    result = {field_name: sorted(set(a.get(field_name, [])) | set(b.get(field_name, []))) for field_name in LIST_FIELDS}
    pairs = {(w["pattern"], w["label"]) for w in a.get("patterns", []) + b.get("patterns", [])}
    result["patterns"] = [{"pattern": w, "label": e} for w, e in sorted(pairs)]
    result["consent"] = a.get("consent", True) and b.get("consent", True)  # false in either wins
    return result


def missing(current: dict, snapshot: dict) -> dict:
    """What from the approved snapshot is missing in the current file (a loosening waiting for a human)."""
    result = {field_name: sorted(set(snapshot.get(field_name, [])) - set(current.get(field_name, []))) for field_name in LIST_FIELDS}
    present = {(w["pattern"], w["label"]) for w in current.get("patterns", [])}
    result["patterns"] = [w for w in snapshot.get("patterns", []) if (w["pattern"], w["label"]) not in present]
    if snapshot.get("consent", True) is False and current.get("consent", True) is not False:
        result["consent"] = True  # turning asking back on is a loosening: the approved `false` stays in force
    return {k: v for k, v in result.items() if v}


def _digest(data: dict) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]


def _save(file: Path, data: dict) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    tmp = file.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, file)


def _admin_trusted() -> bool:
    """`ADMIN` must be a regular file owned by root that others cannot write — else pkexec is not even tried."""
    try:
        st = os.lstat(ADMIN)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == ADMIN_OWNER_UID and not st.st_mode & 0o022


def add_via_helper(root: str) -> bool:
    """System mode: `pkexec <HELPER> <root>` (the wrapper runs `piigate-admin project-add`) (additions only; the helper re-reads the project file).
    True on exit 0. No stdin, minimal environment, short timeout — the hook must never hang on it."""
    if not _admin_trusted():
        return False
    try:
        done = subprocess.run(
            [PKEXEC, HELPER, root],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
            timeout=ADD_TIMEOUT_S,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    return done.returncode == 0


def _store_additions(root: str, current: dict) -> bool:
    """The current file (only additions vs the baseline) becomes the snapshot. User mode: written here. System mode:
    through the helper; False when that failed — the caller must then block the project (no failure state is kept in
    user-writable places, so the next call simply tries again)."""
    if not config.system_mode():
        _save(_snapshot_file(root), {"path": root, "approved": current})
        return True
    return add_via_helper(root)


def _verified(digest: str, patterns: list[str]) -> str | None:
    """Subprocess probe once per pattern set (the result is kept in the filter's data directory)."""
    file = cache_dir() / "verified.json"
    try:
        known = set(json.loads(file.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        known = set()
    if digest in known:
        return None
    if reason := _probe(patterns):
        return reason
    try:
        _save(file, sorted(known | {digest})[-500:])
    except OSError:
        pass
    return None


def _read_strict(root: str) -> str | None:
    """System mode: `<root>/.claude/piigate.json` as the helper reads it — no symlink in the last two components, a
    regular file up to MAX_FILE_SIZE (opened O_NONBLOCK: a FIFO is refused, it cannot hang the hook). None when it does
    not exist."""
    file = Path(root) / FILE
    try:
        dfd = os.open(Path(root) / ".claude", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise FilterError(f"{file.parent}: not a plain directory ({e.strerror})") from None
    try:
        fd = os.open("piigate.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise FilterError(f"{file}: cannot be read ({e.strerror}); symlinks are not allowed") from None
    finally:
        os.close(dfd)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise FilterError(f"{file}: not a regular file")
        raw = f.read(MAX_FILE_SIZE + 1)
    if len(raw) > MAX_FILE_SIZE:
        raise FilterError(f"{file}: larger than {MAX_FILE_SIZE // 1024} KiB")
    return raw.decode("utf-8", "replace")


def load_current(root: str) -> dict:
    file = Path(root) / FILE
    if config.system_mode():
        text = _read_strict(root)
        if text is None:
            return validate({}, str(file))
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            raise FilterError(f"{file}: unreadable JSON") from None
        result = validate(data, str(file))
        for field_name in LIST_FIELDS:
            if len(result[field_name]) > MAX_LIST_ENTRIES:
                raise FilterError(f"{file}: `{field_name}` has more than {MAX_LIST_ENTRIES} entries")
        return result
    if not file.is_file():
        return validate({}, str(file))
    try:
        data = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise FilterError(f"{file}: unreadable JSON ({type(e).__name__})") from None
    return validate(data, str(file))


def load_snapshot(root: str) -> dict | None:
    file = _snapshot_file(root)
    if not file.is_file():
        return None
    try:
        return validate(json.loads(file.read_text(encoding="utf-8"))["approved"], "approved snapshot")
    except (OSError, ValueError, KeyError, TypeError):
        raise FilterError(f"approved snapshot {file} is corrupt — a human must run: piigate project approve") from None


def approve(root: str) -> dict:
    """The current file becomes the snapshot (removals take effect) — human only (the piigate CLI)."""
    if config.system_mode():
        raise FilterError("in system mode snapshots are written only by piigate-admin (root)")
    current = load_current(root)
    _save(_snapshot_file(root), {"path": root, "approved": current})
    return current


def state(cwd: str | None) -> dict | None:
    """Effective project filters (the union) or {"error": …}; None — a project without a file and without a snapshot."""
    root = find(cwd)
    if root is None:
        return None
    file = str(Path(root) / FILE)
    try:
        current = load_current(root)
        snapshot = load_snapshot(root)
        if snapshot is None or not missing(current, snapshot):
            if snapshot != current:
                try:
                    stored = _store_additions(root, current)
                except OSError:
                    stored = True  # user mode: without the snapshot the union still applies in this call
                if not stored:
                    raise FilterError(
                        "piigate could not record this project's new protections (piigate-admin project-add failed) — "
                        "the project is blocked until they are recorded; check the polkit setup or run piigate project approve"
                    )
            snapshot = current
        effective = total(current, snapshot)
        digest = _digest(effective)
        if effective["patterns"] and (reason := _verified(digest, [w["pattern"] for w in effective["patterns"]])):
            raise FilterError(f"{file}: {reason}")
    except FilterError as e:
        return {"root": root, "file": file, "error": str(e)}
    effective["patterns_re"] = [(re.compile(w["pattern"]), w["label"]) for w in effective["patterns"]]
    return {
        "root": root,
        "file": file,
        "digest": digest,
        "pending": missing(current, snapshot),
        **effective,
    }


def _dirs(p: dict) -> list[str]:
    return [k if k.startswith(("/", "~")) else str(Path(p["root"]) / k) for k in p["directories"]]


def merged_state(directories: list[str | None]) -> dict | None:
    """Union of the filters of several projects (cwd, which the agent changes with `cd`, and the session directory,
    which it cannot change). An error in one file does NOT drop the others' filters: valid ones still apply, and the
    error adds a denial (`error`, `file`)."""
    states, roots = [], set()
    for folder in directories:
        # System mode: every ancestor project counts — a nested `.claude/piigate.json` (even `{}`) the agent creates must
        # not shadow the protections of the project above it. User mode: the nearest one, as before.
        found = find_all(folder) if config.system_mode() else [find(folder)]
        for root in found:
            if root and root not in roots:
                roots.add(root)
                if st := state(root):
                    states.append(st)
    if not states:
        return None
    valid = [st for st in states if not st.get("error")]
    invalid = [st for st in states if st.get("error")]
    result: dict = {
        "root": (valid or invalid)[0]["root"],
        "file": (valid or invalid)[0]["file"],
        "patterns": [],
        "consent": all(st.get("consent", True) for st in valid),
        **{field_name: [] for field_name in LIST_FIELDS},
        "patterns_re": [],
        "pending": {},
        "directories_abs": [],
    }
    for st in valid:
        result.update(total(result, st))
        result["patterns_re"] += [w for w in st["patterns_re"] if w not in result["patterns_re"]]
        result["pending"] = {**st["pending"], **result["pending"]}
        result["directories_abs"] += _dirs(st)
    if invalid:
        result["error"], result["file"], result["error_root"] = (invalid[0][k] for k in ("error", "file", "root"))
    result["digest"] = _digest({k: result[k] for k in ("patterns", *LIST_FIELDS, "directories_abs", "consent")})
    return result


def apply(cfg: dict, cwd: str | list[str | None] | None) -> dict:
    """The project layer of the configuration: directories, extensions, SSH commands with tables, labels, columns."""
    p = merged_state(cwd if isinstance(cwd, list) else [cwd])
    cfg["project"] = p
    if not p:
        return cfg  # on a file error the other projects' valid filters are still added (the gate adds the denial)
    if p.get("consent") is False:
        cfg["consent"] = False  # a project can only turn asking off, never on
    z = cfg["sources"]
    z["directories"] = list(z["directories"]) + p["directories_abs"]
    z["extensions"] = list(z["extensions"]) + [e for e in p["extensions"] if e not in z["extensions"]]
    if p["tables"]:
        # only queries on a server (ssh) — local databases are sandboxes the agent fully controls anyway
        names = "|".join(re.escape(t) for t in p["tables"])
        z["commands"] = list(z["commands"]) + [
            rf"(?i)\bssh\b.*\b(?:from|join|update|into|table)\s+[`\"'\[]?(?:\w+\.)?(?:{names})\b"
        ]
    sensitive = {k.casefold() for k in p["sensitive_columns"]}
    t = cfg["tables"]
    t["plain_columns"] = [k for k in t.get("plain_columns", []) if k.casefold() not in sensitive]
    cfg["text"]["labels"] = {**{w["label"]: w["label"] for w in p["patterns"]}, **cfg["text"]["labels"]}
    return cfg


# --- use in detection -----------------------------------------------------------------------------


def fragments(text: str, cfg: dict) -> list[Fragment]:
    if not cfg.get("project"):
        return []
    return rules.in_both_views(lambda t: _fragments(t, cfg["project"]), text)


def _fragments(text: str, p: dict) -> list[Fragment]:
    result = []
    for r, label in p["patterns_re"]:
        for m in r.finditer(text):
            if m.end() > m.start():
                result.append(Fragment(m.start(), m.end(), label, 3))
    return result


def labels(cfg: dict) -> set[str]:
    p = cfg.get("project")
    return {w["label"] for w in p["patterns"]} if p else set()


def columns(cfg: dict) -> set[str]:
    p = cfg.get("project")
    return {k.casefold() for k in p["sensitive_columns"]} if p else set()


INSERT_RE = re.compile(r"(?is)\b(?:INSERT\s+INTO|COPY)\s+[^\s(]+\s*\(([^)]{1,4000})\)\s*(?:VALUES|FROM\s+stdin)")
SEPARATORS = re.compile(r"[,;\t|]")


def columns_in_text(text: str, cfg: dict) -> int:
    """Project sensitive columns with data: the INSERT/COPY column list, or a CSV header row followed by rows."""
    sensitive = columns(cfg)
    if not sensitive:
        return 0
    counter = 0
    for m in INSERT_RE.finditer(text):
        names = {n.strip(" `\"'[]\n\t").casefold() for n in m.group(1).split(",")}
        counter += len(names & sensitive)
    lines = text.splitlines()
    for i, line in enumerate(lines[:-1]):
        cells = {k.strip(" \"'`").casefold() for k in SEPARATORS.split(line)}
        if len(cells) > 1 and cells & sensitive and lines[i + 1].strip():
            counter += len(cells & sensitive)
    return counter


def is_exempt(p: dict, s: str, cwd: str) -> bool:
    """Whether `s` is the invalid project file itself, which may be read and fixed: a regular file (not a symlink or a
    hard link — it could point to a data file), up to MAX_FILE_SIZE, in `<project>/.claude/`. The filter still checks
    its content."""
    if not s:
        return False
    full_path = s if os.path.isabs(s) else os.path.join(cwd, s)
    file = p["file"]
    try:
        if os.path.islink(full_path) or os.path.islink(file) or os.path.realpath(full_path) != os.path.realpath(file):
            return False
        if os.path.realpath(os.path.dirname(file)) != os.path.realpath(os.path.join(p.get("error_root", p["root"]), ".claude")):
            return False
        if not os.path.exists(file):
            return True  # Write of a new file in place of a deleted one
        st = os.stat(file)
        return os.path.isfile(file) and st.st_nlink == 1 and st.st_size <= MAX_FILE_SIZE
    except OSError:
        return False


def error_denial(cfg: dict, tool: str, tool_input: dict, cwd: str) -> str | None:
    """Invalid project file → deny everything except Read (filtered) and Write of the file itself — Edit would show part of
    the file without the output filter."""
    p = cfg.get("project")
    if not p or not p.get("error"):
        return None
    if tool in ("Read", "Write") and is_exempt(p, str(tool_input.get("file_path") or ""), cwd):
        return None
    return (
        f"piigate: the project filter file is invalid — {p['error']}. Until it is fixed the filter denies everything in "
        f"this project (deny by default); only Read and Write (the whole file anew) of {p['file']} are allowed."
    )


def require_valid(cfg: dict) -> None:
    p = cfg.get("project")
    if p and p.get("error"):
        raise FilterError(f"the project filter file is invalid — {p['error']}")
