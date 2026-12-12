"""Configuration: plugin defaults + ~/.config/piigate/config.json (dicts are merged, lists replaced)."""

import hashlib
import json
import os
import pwd
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]  # plugin directory
DEFAULT_CONFIG = ROOT / "config.json"

# System mode: root-owned settings in SYSTEM_DIR/config.json. The user's config file then only TIGHTENS them
# (`tighten`), and the environment variables below are ignored — a model could set them for a hook or the engine.
SYSTEM_DIR = Path("/etc/piigate")
SYSTEM_OWNER_UID = 0  # tests patch it
SYSTEM_IGNORED_ENV = frozenset(
    {"PIIGATE_CONFIG_DIR", "PIIGATE_DATA_DIR", "PIIGATE_FAKE_ENGINE", "PIIGATE_SOCKET", "PIIGATE_WHEEL_DIR", "XDG_DOCUMENTS_DIR",
     "XDG_DATA_HOME", "XDG_RUNTIME_DIR"}
)


def system_mode() -> bool:
    """Does the system configuration exist? A dangling symlink, a directory or an unreadable entry count as existing —
    system mode never falls back to the user's configuration just because the file is broken."""
    try:
        os.lstat(SYSTEM_DIR / "config.json")
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return True


def env(name: str) -> str | None:
    """Environment variable; None in system mode for the variables the user (or the model) must not steer."""
    if name in SYSTEM_IGNORED_ENV and system_mode():
        return None
    return os.environ.get(name)


def config_dir() -> Path:
    # PIIGATE_CONFIG_DIR is for tests only; the gate denies Bash commands that set PIIGATE_*.
    return Path(env("PIIGATE_CONFIG_DIR") or Path(home_dir()) / ".config" / "piigate")


def data_dir() -> Path:
    return Path(env("PIIGATE_DATA_DIR") or Path(home_dir()) / ".local" / "share" / "piigate")


def _merge(base: dict, changes: dict) -> dict:
    result = dict(base)
    for k, v in changes.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _merge(result[k], v)
        else:
            result[k] = v
    return result


def _check_owner() -> None:
    """The system directory and file must belong to SYSTEM_OWNER_UID, be real (no symlink) and not writable by others."""
    for path, kind in ((SYSTEM_DIR, stat.S_ISDIR), (SYSTEM_DIR / "config.json", stat.S_ISREG)):
        try:
            st = os.lstat(path)
        except OSError as e:
            raise ValueError(f"{path.name or path}: {type(e).__name__}") from None
        if not kind(st.st_mode):
            raise ValueError(f"{path.name or path}: not a regular file or directory")
        if st.st_uid != SYSTEM_OWNER_UID or st.st_mode & 0o022:
            raise ValueError(f"{path.name or path}: must be owned by root and not writable by group or others")


MAX_CONFIG_BYTES = 1024 * 1024  # a configuration file larger than this is an error, never read whole


def _read_json_object(path: Path) -> dict:
    """The JSON object in `path`; ValueError (also for OSError, bad UTF-8, a non-object) with a short reason.
    Opened non-blocking and only when it is a regular file (a FIFO would hang, /dev/zero would eat memory); a symlink to
    a regular file is fine. At most MAX_CONFIG_BYTES are read."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(f"{path.name}: not a regular file")
            raw = b""
            while len(raw) <= MAX_CONFIG_BYTES:
                chunk = os.read(fd, MAX_CONFIG_BYTES + 1 - len(raw))
                if not chunk:
                    break
                raw += chunk
        finally:
            os.close(fd)
        if len(raw) > MAX_CONFIG_BYTES:
            raise ValueError(f"{path.name}: larger than {MAX_CONFIG_BYTES} bytes")
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, RecursionError) as e:
        raise ValueError(f"{path.name}: {type(e).__name__}") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: a JSON object expected")
    return data


def _leaves(node: dict, prefix: str, schema, known: dict):
    """(key, value) pairs of an overlay as the schema sees them; `_*` keys are comments. A dict that is not itself
    a setting is walked; anything else is a leaf (unknown ones are reported by the caller)."""
    for k, v in node.items():
        if k.startswith("_"):
            continue
        key = f"{prefix}{k}"
        if isinstance(v, dict) and not (key in known and known[key].kind == "dict"):
            yield from _leaves(v, key + ".", schema, known)
        else:
            yield key, v


def _probed(patterns: list) -> str | None:
    """Subprocess probe of an overlay regex list, once per list (verdict cached by sha256 in the data directory,
    like the project filters). A forged "ok" entry can only skip the cost check of a list that is merged as a UNION
    (`adds`): it cannot remove or weaken anything, the worst case is a slow pattern — which hooks/run.sh still caps."""
    from . import schema

    digest = hashlib.sha256(json.dumps(patterns).encode()).hexdigest()[:32]
    file = data_dir() / "overlay-verified.json"
    try:
        known = set(json.loads(file.read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        known = set()
    if digest in known:
        return None
    if reason := schema.probe(patterns):
        return reason
    try:
        file.parent.mkdir(parents=True, exist_ok=True)
        tmp = file.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(json.dumps(sorted(known | {digest})[-500:]), encoding="utf-8")
        os.replace(tmp, file)
    except OSError:
        pass
    return None


def tighten(base: dict, overlay: dict) -> tuple[dict, list[str]]:
    """`base` with the changes of `overlay` that do not weaken protection. Returns the merged config and the list of
    ignored keys with the reason (`key: why`). Per schema key: `adds` lists are merged as a union (base items stay),
    root-only and unknown keys, invalid values and anything `schema.is_loosening` says loosens are ignored."""
    from . import schema

    known = schema.by_key()
    result, ignored = base, []
    for key, value in _leaves(overlay, "", schema, known):
        s = known.get(key)
        if s is None:
            ignored.append(f"{key}: unknown setting")
        elif s.direction == "root_only":
            ignored.append(f"{key}: only the system configuration may change it")
        elif errors := schema.validate(schema.set_({}, key, value), probe=False):
            ignored.append(errors[0])
        elif s.kind == "regex_list" and value and (reason := _probed(value)):
            ignored.append(f"{key}: {reason}")
        else:
            old = schema.get(result, key)
            if s.direction == "adds":
                if not isinstance(old, list) or not isinstance(value, list):
                    ignored.append(f"{key}: a list expected")
                    continue
                merged = list(old) + [x for x in value if x not in old]
                result = schema.set_(result, key, merged)
            elif schema.is_loosening(key, old, value):
                ignored.append(f"{key}: would weaken the system setting")
            else:
                result = schema.set_(result, key, value)
    return result, ignored


_report: dict = {"system": False, "ignored": [], "error": None}


def load_report() -> dict:
    """What the last `load()` did: `system` mode, overlay keys it `ignored` (with reasons) and the system `error`
    (set when the system configuration is broken and the gate denies). For `status` and the settings window."""
    return {"system": _report["system"], "ignored": list(_report["ignored"]), "error": _report["error"]}


def _load_base() -> dict:
    global _report
    cfg = json.loads(DEFAULT_CONFIG.read_text(encoding="utf-8"))
    if not system_mode():
        _report = {"system": False, "ignored": [], "error": None}
        user_cfg = config_dir() / "config.json"
        if user_cfg.is_file():
            cfg = _merge(cfg, json.loads(user_cfg.read_text(encoding="utf-8")))
        return cfg
    from . import FilterError, schema

    _report = {"system": True, "ignored": [], "error": None}
    try:
        _check_owner()
        system = _read_json_object(SYSTEM_DIR / "config.json")
        if errors := schema.validate(system, probe=False):
            raise ValueError("; ".join(errors[:3]))
    except ValueError as e:
        _report["error"] = f"system configuration is broken ({e})"
        raise FilterError(f"{_report['error']} — denying everything (deny by default); an administrator must fix it") from None
    cfg = _merge(cfg, system)
    user_cfg = config_dir() / "config.json"
    if user_cfg.exists():  # a FIFO or device is refused by _read_json_object, not skipped
        try:
            overlay = _read_json_object(user_cfg)
        except ValueError as e:
            _report["ignored"].append(f"user configuration ignored ({e})")
        else:
            cfg, ignored = tighten(cfg, overlay)
            _report["ignored"] += ignored
    return cfg


def load(cwd: str | None = None) -> dict:
    """cwd — working directory (hook, piigate CLI, MCP server): adds the project filters from `.claude/piigate.json` of this
    directory and of the session directory (`CLAUDE_PROJECT_DIR`), plus the in-project data directories."""
    cfg = _load_base()
    from . import project  # lazy import: project uses this module

    if cwd is None:
        return _add_project_dirs(project.apply(cfg, None), [])
    # the agent can change cwd (`cd /`) but not CLAUDE_PROJECT_DIR (the session directory); the union of both projects' filters applies
    cfg = project.apply(cfg, [cwd, os.environ.get("CLAUDE_PROJECT_DIR")])
    return _add_project_dirs(cfg, project_roots(cwd))


# --- in-project directories --------------------------------------------------------------------------

GITDIR_FILE_LIMIT = 4096  # pointer files and `.gitignore` markers are small; anything larger is not read
GITIGNORE = "# piigate: sensitive data or filtered copies — nothing in this directory goes into git\n*\n"


def _outside_home(folder: Path) -> bool:
    """A directory below home (not home itself, not one of its ancestors, not /)."""
    d = Path(home_dir())
    return folder != d and folder not in d.parents and folder != Path("/")


def git_root(cwd: str | None) -> str | None:
    """Nearest ancestor with `.git` (a directory or a worktree file) — without running git (the gate runs on every tool call)."""
    if not cwd:
        return None
    p = Path(os.path.realpath(cwd))
    for folder in (p, *p.parents):
        if not _outside_home(folder):
            return None
        if (folder / ".git").exists():
            return str(folder)
    return None


def project_roots(cwd: str | None) -> list[str]:
    """The session directory (`CLAUDE_PROJECT_DIR`, the agent cannot change it) and the git root of the working
    directory — the first one holds the copies. Without a session or repo (home directory, /tmp): empty, the global
    directories apply."""
    result = []
    session = os.environ.get("CLAUDE_PROJECT_DIR")
    for k in (os.path.realpath(session) if session else None, git_root(cwd)):
        if k and _outside_home(Path(k)) and k not in result:
            result.append(k)
    return result


WORKTREE_LIMIT = 64


def read_small(path: Path | str) -> str | None:
    """Text of a small pointer file (`.git`, `commondir`, `gitdir`); None when it is missing, not a regular file (a FIFO
    or a device would block or never end), too large, not UTF-8 or contains a NUL. Never blocks, never follows a symlink."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, GITDIR_FILE_LIMIT + 1)
        if len(data) > GITDIR_FILE_LIMIT or b"\x00" in data:
            return None
        return data.decode("utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        os.close(fd)


def _resolve(value: str, base: Path) -> Path:
    p = Path(value)
    return Path(os.path.realpath(p if p.is_absolute() else base / p))


def worktree_roots(root: str) -> list[str]:
    """Top directories of every git worktree of the repository `root` belongs to — the main one and the linked ones —
    read from files only, without running git (the gate runs on every tool call). The given root comes first. Stale
    entries, garbage, oversized files and read errors are skipped; a submodule or a plain directory is just itself.
    The pointer files can be edited (or the registry broken) by the agent, so this list is a convenience that widens
    the protected set; it is not the only safeguard — the gate also walks the directory tree on a recursive search.
    Never raises: on any error only the given root is returned."""
    try:
        return _worktree_roots(root)
    except (OSError, ValueError):
        start = Path(os.path.realpath(root))
        return [str(start)] if _outside_home(start) else []


def _worktree_roots(root: str) -> list[str]:
    start = Path(os.path.realpath(root))
    result = [start]
    marker = start / ".git"
    common: Path | None = None
    if marker.is_dir() and not marker.is_symlink():
        common = marker
    elif marker.is_file():
        text = read_small(marker)
        if text and text.startswith("gitdir:"):
            git_dir = _resolve(text[len("gitdir:") :].strip(), start)
            if (pointer := read_small(git_dir / "commondir")) is not None:  # no commondir: a submodule, not a linked worktree
                common = _resolve(pointer, git_dir)
    if common is None:
        return [str(start)] if _outside_home(start) else []
    if common.name == ".git" and common.parent not in result:
        result.append(common.parent)
    try:
        entries = sorted(e for e in (common / "worktrees").iterdir() if e.is_dir())
    except OSError:
        entries = []
    found = 0
    for entry in entries[: 8 * WORKTREE_LIMIT]:  # only entries with a valid `gitdir` count towards the limit
        if (pointer := read_small(entry / "gitdir")) is None:
            continue
        try:
            dot_git = _resolve(pointer, entry)
        except (OSError, ValueError):
            continue
        if dot_git.name == ".git" and dot_git.parent.is_dir():
            found += 1
            if dot_git.parent not in result:
                result.append(dot_git.parent)
            if found >= WORKTREE_LIMIT:
                break
    return [str(k) for k in result if _outside_home(k)]


def _add_project_dirs(cfg: dict, roots: list[str]) -> dict:
    names = cfg.get("project_directories", {})
    anon_cfg = cfg.setdefault("anonymization", {})
    anon_cfg["directories"] = [anon_cfg.get("directory", DEFAULT_ANONYMIZED)]  # all copy directories — the gate allows reading them directly
    w = cfg["in_project"] = {"sensitive": [], "anonymized": []}
    if n := names.get("sensitive"):
        # the session and repo roots first (the first one holds the copies), then the other worktrees of those repos: the
        # protected set may grow, the readable Anonymized-data set below must not (a `gitdir` file can be planted)
        every = list(roots)
        for k in roots:
            every += [x for x in worktree_roots(k) if x not in every]
        w["sensitive"] = [os.path.join(k, n) for k in every]
        z = cfg["sources"]
        z["directories"] = list(z["directories"]) + [k for k in w["sensitive"] if k not in z["directories"]]
    if n := names.get("anonymized"):
        # a symlink instead of a directory (`ln -s ~/Downloads Anonymized-data`) would lift content checks from its target — skipped
        w["anonymized"] = [os.path.join(k, n) for k in roots if not os.path.islink(os.path.join(k, n))]
        if w["anonymized"]:
            anon_cfg["directory"] = w["anonymized"][0]
            anon_cfg["directories"] = w["anonymized"] + anon_cfg["directories"]
    return cfg


def anonymized_dirs(cfg: dict) -> list[str]:
    """The copy directory (first) and the others — the global one stays readable in a project session too."""
    anon_cfg = cfg.get("anonymization", {})
    keys = [anon_cfg.get("directory", DEFAULT_ANONYMIZED), *anon_cfg.get("directories", [])]
    return list(dict.fromkeys(expand(k) for k in keys))


def trusted_anonymized_dirs(cfg: dict) -> list[str]:
    """`anonymized_dirs` for the content-check EXEMPTION (the gate): in system mode without the global directories
    reached through a symlink. The full list stays the destination of `piigate anonymize` (index 0 is always there)."""
    anon_cfg = cfg.get("anonymization", {})
    keys = [anon_cfg.get("directory", DEFAULT_ANONYMIZED), *anon_cfg.get("directories", [])]
    if system_mode():
        in_project = set(cfg.get("in_project", {}).get("anonymized", []))
        keys = [k for k in keys if k in in_project or _no_symlink(expand_tilde(os.path.expandvars(k)))]
    return list(dict.fromkeys(expand(k) for k in keys))


def _no_symlink(path: str) -> bool:
    """No component of `path` below the home directory (or of the whole path outside it) is a symlink — a global
    anonymized directory is exempt from content checks, so a planted link must not be trusted in system mode."""
    home = home_dir().rstrip("/")
    parts = Path(path).parts
    start = len(Path(home).parts) if path.startswith(home + "/") else 1
    current = Path(*parts[:start])
    for part in parts[start:]:
        current = current / part
        if os.path.islink(current):
            return False
    return True


def ensure_gitignore(folder: str | Path) -> None:
    """`.gitignore` with `*` in an existing in-project data directory — appended when missing or when `*` is gone.
    The hook writes with the user's permissions: neither the directory nor the file may be a symlink (a planted
    `.gitignore -> ~/.bashrc`)."""
    p = Path(folder) / ".gitignore"
    try:
        if os.path.islink(folder) or not Path(folder).is_dir() or os.path.islink(p):
            return
        fd = os.open(p, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o644)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size > GITDIR_FILE_LIMIT:
                return  # a FIFO, a device or a huge file: neither read nor appended to (the directory is protected by name)
            with os.fdopen(fd, "r+", encoding="utf-8", closefd=False) as f:
                f.seek(0)
                content = f.read()
                if "*" not in content.splitlines():
                    f.write(("\n" if content and not content.endswith("\n") else "") + ("\n" if content else "") + GITIGNORE)
        finally:
            os.close(fd)
    except (OSError, UnicodeDecodeError):
        pass  # a missing .gitignore does not weaken the gate; a read-only directory stays as it is


def ensure_project_gitignore(cfg: dict) -> None:
    for k in [*cfg.get("in_project", {}).get("sensitive", []), *cfg.get("in_project", {}).get("anonymized", [])]:
        ensure_gitignore(k)


def home_dir() -> str:
    """Home directory from the user database, not from $HOME (the model could prefix a command with HOME=…)."""
    return pwd.getpwuid(os.getuid()).pw_dir


DOCUMENTS = "{documents}"  # placeholder in config paths: the XDG documents directory
DEFAULT_ANONYMIZED = DOCUMENTS + "/piigate/Anonymized-data"


_documents_cache: tuple = (None, "")


def check_documents_value(value) -> str:
    """The `paths.documents` rule: a string, "" (unset), "~", "~/…" or an absolute path; returns it with ~ expanded."""
    if not isinstance(value, str):
        raise ValueError("paths.documents: a string expected")
    if value == "~" or value.startswith("~/"):
        value = home_dir() + value[1:]
    if value and not os.path.isabs(value):
        raise ValueError("paths.documents: an absolute path or ~/… expected")
    return value


def _system_documents() -> str:
    """`paths.documents` of the system file (re-read when the file changes); "" when unset. A value that cannot be
    used (or an unreadable file) is an error — never a silent fallback to ~/Documents."""
    from . import FilterError

    global _documents_cache
    try:
        st = os.stat(SYSTEM_DIR / "config.json")
        key = (str(SYSTEM_DIR), st.st_mtime_ns, st.st_size, st.st_ino)
        if _documents_cache[0] != key:
            value = (_read_json_object(SYSTEM_DIR / "config.json").get("paths") or {}).get("documents", "")
            value = check_documents_value(value)
            _documents_cache = (key, value)
        return _documents_cache[1]
    except (OSError, ValueError) as e:
        _report["error"] = f"system configuration is broken ({e})"
        raise FilterError(f"{_report['error']} — denying everything (deny by default)") from None


def documents_dir() -> str:
    """XDG documents directory: `XDG_DOCUMENTS_DIR` from the environment or ~/.config/user-dirs.dirs, else ~/Documents.
    The gate denies Bash commands that mention XDG_DOCUMENTS_DIR (a prefix would move the sensitive directories for `piigate`)."""
    if system_mode():
        # never from ~/.config/user-dirs.dirs or the environment (the agent can write both): the root-owned setting
        value = _system_documents()
        return (value if value else os.path.join(home_dir(), "Documents")).rstrip("/")
    value = env("XDG_DOCUMENTS_DIR") or ""
    if not value:
        try:
            text = (Path(home_dir()) / ".config" / "user-dirs.dirs").read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            text = ""
        if m := re.search(r'^\s*XDG_DOCUMENTS_DIR\s*=\s*"?([^"\n]*)"?\s*$', text, re.M):
            value = m.group(1)
    if value.startswith("$HOME"):
        value = home_dir() + value[len("$HOME") :]
    elif value.startswith("~"):
        value = home_dir() + value[1:]
    if not value or not os.path.isabs(value) or os.path.realpath(value) == os.path.realpath(home_dir()):
        value = os.path.join(home_dir(), "Documents")  # user-dirs.dirs sets a disabled dir to $HOME
    return value.rstrip("/")


def expand_tilde(path: str) -> str:
    if path == DOCUMENTS or path.startswith(DOCUMENTS + "/"):
        return documents_dir() + path[len(DOCUMENTS) :]
    if path == "~" or path.startswith("~/"):
        return home_dir() + path[1:]
    return os.path.expanduser(path)


def expand(path: str) -> str:
    return os.path.realpath(expand_tilde(os.path.expandvars(path)))


def sensitive_dirs(cfg: dict) -> list[str]:
    return [expand(k) for k in cfg["sources"]["directories"]]


def sensitive_name(cfg: dict) -> str | None:
    """Name of the in-project sensitive directory (`project_directories.sensitive`) — a directory of that name is
    sensitive in ANY project, also one the session knows nothing about."""
    return (cfg.get("project_directories") or {}).get("sensitive") or None


def in_sensitive(cfg: dict, real_path: str) -> bool:
    """A RESOLVED path counts as sensitive: inside a configured sensitive directory (the in-project ones of every
    worktree included) or below a directory named like the in-project one. Call it on the realpath, so that a symlink
    from a sensitive directory to the outside loses the permission."""
    n = sensitive_name(cfg)
    if n and n in Path(real_path).parts:
        return True
    return any(real_path == k or real_path.startswith(k.rstrip("/") + "/") for k in sensitive_dirs(cfg))


def runtime_base() -> str | None:
    """XDG runtime directory: from the environment in user mode; in system mode only /run/user/<uid> when it exists and
    belongs to this user (XDG_RUNTIME_DIR is ignored)."""
    if not system_mode():
        return os.environ.get("XDG_RUNTIME_DIR")
    base = Path("/run/user") / str(os.getuid())
    try:
        return str(base) if base.is_dir() and base.stat().st_uid == os.getuid() else None
    except OSError:
        return None


def protected_dirs(cfg: dict) -> list[str]:
    result = [expand(k) for k in cfg["protected"]]
    result += [str(data_dir().resolve()), str(config_dir().resolve())]
    if system_mode():
        result.append(str(SYSTEM_DIR.resolve()))
    # the local engine's socket directory: a model that binds its own socket there could answer "nothing found"
    runtime = runtime_base()
    if runtime:
        result.append(str(Path(runtime).resolve() / "piigate"))
    # the installed plugin copy (cache) — otherwise the model could loosen the default configuration
    plugin = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if plugin and "/plugins/cache/" in plugin:
        result.append(expand(plugin))
    return sorted(set(result))
