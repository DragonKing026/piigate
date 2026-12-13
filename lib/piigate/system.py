"""Installation checks of the system mode: what `piigate status` prints and the settings window's "Stan" block shows.

Read-only. Every path is built under `root_prefix` (tests build a fake tree there); the expected owner is `ROOT_UID`
(tests override it with their own uid). A check never raises: a missing or unreadable file is a failed check.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
import pwd
import re
import secrets
import shutil
import stat
import sys
import tarfile
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from . import config

ROOT_UID = 0  # the owner of every file the checks look at; tests override it
MAX_READ = 4 * 1024 * 1024
MANAGED_FILE = "etc/claude-code/managed-settings.d/50-piigate.json"
# Variables that would let the user (or the model) run code inside the hooks' interpreter, pinned empty by the managed entry.
# SHELLOPTS/BASHOPTS: the hooks start as /bin/sh trampolines, which (unlike `bash -p`) honour them — `noexec` there would
# make a hook print nothing, and a PostToolUse hook without output shows the original.
PINNED_ENV = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "BASH_ENV", "ENV",
              "SHELLOPTS", "BASHOPTS")  # fmt: skip


# Directories whose write access would let someone replace the installed files.
PARENT_DIRS = ("opt/piigate", "etc/claude-code/managed-settings.d", "usr/local/bin")
# rootwhy is trusted only as root's regular file with exactly this mode — here and in consent.askpass() (ASKPASS_MODE).
ROOTWHY_MODE = 0o755


@dataclass
class Check:
    ok: bool
    text: dict  # {"pl": ..., "en": ...}


def _t(pl: str, en: str) -> dict:
    return {"pl": pl, "en": en}


def managed_settings() -> dict:
    """The entry piigate owns in /etc/claude-code/managed-settings.d/50-piigate.json."""
    return {
        "extraKnownMarketplaces": {"piigate": {"source": {"source": "directory", "path": "/opt/piigate/current"}}},
        "enabledPlugins": {"piigate@piigate": True},
        "env": dict.fromkeys(PINNED_ENV, ""),
    }


def _owned(path: Path, kind, mode: int | None = None) -> str | None:
    """None when `path` is a real object of `kind`, owned by ROOT_UID and not writable by group/others (and, when
    `mode` is given, with exactly these permission bits); otherwise the reason."""
    try:
        st = os.lstat(path)
    except OSError as e:
        return type(e).__name__
    if not kind(st.st_mode):
        return "wrong type"
    if st.st_uid != ROOT_UID:
        return f"owner uid {st.st_uid}"
    if st.st_mode & 0o022 and not stat.S_ISLNK(st.st_mode):  # a symlink's own mode is always 0777
        return "writable by group or others"
    if mode is not None and stat.S_IMODE(st.st_mode) != mode:
        return f"mode {stat.S_IMODE(st.st_mode):04o}"
    return None


def _read(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        return os.read(fd, MAX_READ)
    finally:
        os.close(fd)


def _file_check(path: Path, label: str, kind, mode: int | None = None) -> Check:
    why = _owned(path, kind, mode)
    shown = label
    if why is None:
        return Check(True, _t(f"{shown}: właściciel root, prawa w porządku", f"{shown}: owned by root, permissions fine"))
    return Check(False, _t(f"{shown}: {why} (oczekiwano roota i braku zapisu dla innych)", f"{shown}: {why} (expected root-owned, not writable by others)"))


def _last_digest(root: Path) -> tuple[str | None, str | None]:
    """(sha256 of the last set/restore journal entry, problem). Torn or invalid lines are skipped."""
    directory = root / "etc/piigate/historia"
    journal = directory / "dziennik.jsonl"
    for path, kind in ((directory, stat.S_ISDIR), (journal, stat.S_ISREG)):
        why = _owned(path, kind)
        if why:
            return None, f"{path.name}: {why}"
    try:
        raw = _read(journal)
    except OSError as e:
        return None, f"dziennik.jsonl: {type(e).__name__}"
    digest = None
    for line in raw.decode("utf-8", "replace").splitlines():
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("sha256"), str):
            digest = entry["sha256"]
    return digest, None


def _content_check(root: Path) -> Check:
    digest, problem = _last_digest(root)
    if problem:
        return Check(False, _t(f"nie można sprawdzić historii zmian ({problem})", f"cannot verify the history ({problem})"))
    if digest is None:
        return Check(False, _t("brak wpisu w historii dla obecnego pliku ustawień",
                               "no history entry for the current file"))  # fmt: skip
    try:
        current = hashlib.sha256(_read(root / "etc/piigate/config.json")).hexdigest()
    except OSError as e:
        return Check(False, _t(f"nie można odczytać config.json ({type(e).__name__})", f"cannot read config.json ({type(e).__name__})"))
    if current == digest:
        return Check(True, _t("ustawienia zgodne z ostatnim wpisem historii", "settings match the last history entry"))
    return Check(False, _t("ustawienia zmienione poza oknem (inne niż w ostatnim wpisie historii)",
                           "settings changed outside the window (they differ from the last history entry)"))  # fmt: skip


def _documents_check(root: Path) -> Check:
    try:
        value = (json.loads(_read(root / "etc/piigate/config.json")).get("paths") or {}).get("documents", "")
    except (OSError, ValueError, AttributeError):
        return Check(False, _t("nie można odczytać paths.documents", "cannot read paths.documents"))
    try:
        value = config.check_documents_value(value)
    except ValueError as e:
        return Check(False, _t(f"niepoprawne paths.documents ({e})", f"invalid paths.documents ({e})"))
    if value:
        return Check(True, _t("paths.documents ustawione", "paths.documents is set"))
    return Check(False, _t("paths.documents puste: {documents} wraca do ~/Documents", "paths.documents is empty: {documents} falls back to ~/Documents"))


def _managed_check(root: Path) -> Check:
    path = root / MANAGED_FILE
    why = _owned(path, stat.S_ISREG)
    if why:
        return Check(False, _t(f"brak poprawnego wpisu 50-piigate.json ({why})", f"managed-settings entry 50-piigate.json is not usable ({why})"))
    try:
        data = json.loads(_read(path))
    except (OSError, ValueError):
        return Check(False, _t("50-piigate.json nieczytelny", "50-piigate.json is unreadable"))
    if data == managed_settings():
        return Check(True, _t("wpis 50-piigate.json zgodny", "managed-settings entry 50-piigate.json is as expected"))
    return Check(False, _t("wpis 50-piigate.json różni się od oczekiwanego", "managed-settings entry 50-piigate.json differs from the expected one"))


def _current_check(root: Path) -> Check:
    link = root / "opt/piigate/current"
    try:
        target = os.readlink(link)
    except OSError:
        return Check(False, _t("brak dowiązania /opt/piigate/current", "/opt/piigate/current is missing or not a symlink"))
    why = _owned(link, stat.S_ISLNK)
    if why:
        return Check(False, _t(f"/opt/piigate/current: {why}", f"/opt/piigate/current: {why}"))
    real = Path(os.path.normpath(root / target.lstrip("/"))) if os.path.isabs(target) else Path(os.path.normpath(link.parent / target))
    base = root / "opt/piigate"
    if real.parent != base:
        return Check(False, _t("/opt/piigate/current wskazuje poza /opt/piigate", "/opt/piigate/current points outside /opt/piigate"))
    why = _owned(real, stat.S_ISDIR)
    if why:
        return Check(False, _t(f"wersja pod /opt/piigate/current: {why}", f"the version under /opt/piigate/current: {why}"))
    return Check(True, _t(f"/opt/piigate/current → {real.name}", f"/opt/piigate/current -> {real.name}"))


def _shebang_check(root: Path) -> Check | None:
    """The installed entry points start exactly with `#!/bin/bash -p` (see PINNED_SHEBANG). None when `current` itself
    is not usable — `_current_check` reports that."""
    if not _current_check(root).ok:
        return None
    real = root / "opt/piigate" / os.path.basename(os.readlink(root / "opt/piigate/current"))
    bad = []
    for rel in ENTRY_POINTS:
        try:
            if not _read(real / rel)[: len(PINNED_SHEBANG)] == PINNED_SHEBANG:
                bad.append(rel)
        except OSError:
            bad.append(rel)
    if bad:
        items = ", ".join(bad)
        return Check(False, _t(f"skrypty startowe bez #!/bin/bash -p: {items} (napraw: piigate system update tej samej wersji)",
                               f"entry points without #!/bin/bash -p: {items} (repair: piigate system update to the same version)"))  # fmt: skip
    return Check(True, _t("skrypty startowe: #!/bin/bash -p", "entry points start with #!/bin/bash -p"))


def _overlay_check() -> Check | None:
    """What the user's overlay did on the last load (only in system mode, where it may just tighten)."""
    if not config.system_mode():
        return None
    from . import FilterError

    try:
        config.load(os.getcwd())
    except FilterError:
        pass  # the error is in the report
    except Exception as e:  # noqa: BLE001 — a status check must not crash
        return Check(False, _t(f"nie można wczytać ustawień ({type(e).__name__})", f"cannot load the settings ({type(e).__name__})"))
    report = config.load_report()
    if report["error"]:
        return Check(False, _t(f"ustawienia systemowe uszkodzone: {report['error']}", f"system settings are broken: {report['error']}"))
    if report["ignored"]:
        items = "; ".join(report["ignored"])
        return Check(True, _t(f"nakładka użytkownika, pominięto: {items}", f"user overlay, ignored: {items}"))
    return Check(True, _t("nakładka użytkownika tylko zaostrza", "user overlay only tightens"))


def any_installed(root_prefix: Path = Path("/")) -> bool:
    """Is any system file there (so `status` prints the section even for a half-done install)?"""
    root = Path(root_prefix)
    if any(os.path.lexists(root / p) for p in ("etc/piigate", MANAGED_FILE)):
        return True
    try:  # /opt/piigate holding only what uninstall leaves is not an installation
        return bool(set(os.listdir(root / "opt/piigate")) - {"current", STUB_DIR})
    except FileNotFoundError:
        return False
    except OSError:
        return True


def checks(root_prefix: Path = Path("/")) -> list[Check]:
    root = Path(root_prefix)
    out = [
        *(_file_check(root / p, "/" + p, stat.S_ISDIR) for p in PARENT_DIRS),
        _file_check(root / "etc/piigate", "/etc/piigate", stat.S_ISDIR),
        _file_check(root / "etc/piigate/config.json", "/etc/piigate/config.json", stat.S_ISREG),
        _content_check(root),
        _documents_check(root),
        _managed_check(root),
        _current_check(root),
        *filter(None, [_shebang_check(root)]),
        _file_check(root / "usr/local/bin/rootwhy", "/usr/local/bin/rootwhy", stat.S_ISREG, ROOTWHY_MODE),
        _file_check(root / "etc/piigate/projekty", "/etc/piigate/projekty", stat.S_ISDIR),
        _file_check(root / POLICY_FILE, "polkit: /" + POLICY_FILE, stat.S_ISREG, 0o644),
        _file_check(root / WRAPPER_DIR, "/" + WRAPPER_DIR, stat.S_ISDIR),
        _file_check(root / WRAPPER_FILE, "/" + WRAPPER_FILE, stat.S_ISREG, 0o755),
        _file_check(root / ICON_FILE, "icon: /" + ICON_FILE, stat.S_ISREG, 0o644),
    ]
    out.append(_gui_check())
    out.append(_runtime_check())
    if (overlay := _overlay_check()) is not None:
        out.append(overlay)
    return out


def _gui_check() -> Check:
    ok = _gui_ok()
    return Check(ok, _t("biblioteki okna ustawień (GTK 4, libadwaita, python3-gi)", "GUI libraries (GTK 4, libadwaita, python3-gi)")
                 if ok else _t(
        "brak bibliotek okna ustawień (GTK 4, libadwaita, python3-gi) — uruchom `piigate system update <zainstalowana wersja> <sha256>` "
        f"albo doinstaluj pakiety: {GUI_PACKAGES_HELP}",
        "GUI libraries (GTK 4, libadwaita, python3-gi) are missing — run `piigate system update <installed version> <sha256>` "
        f"as a repair, or install the packages: {GUI_PACKAGES_HELP}"))  # fmt: skip


def _runtime_check() -> Check:
    missing = _runtime_missing()
    if not missing:
        return Check(True, _t("narzędzia pluginu (rg, pdftotext, uv)", "plugin tools (rg, pdftotext, uv)"))
    names = ", ".join(missing)
    return Check(False, _t(
        f"brak narzędzi pluginu: {names} — uruchom `piigate system update <zainstalowana wersja> <sha256>` albo doinstaluj "
        "ripgrep, poppler (pdftotext), uv",
        f"plugin tools missing: {names} — run `piigate system update <installed version> <sha256>` as a repair, or install "
        "ripgrep, poppler (pdftotext), uv"))  # fmt: skip


# --- installer (root; `install/system.sh` → `lib/system_main.py`) --------------------------------------------------
#
# Threat model: the agent on the user's account writes anything the user can (home, symlinks, FIFOs, races) but does not
# know the root password. So root never executes or trusts anything from there: the code comes from a release verified by
# sha256 (given in the command line, so the password dialog shows it), files in the user's home are opened component by
# component with O_NOFOLLOW (through directory fds, never by a path root would resolve again), and nothing in the user's
# home is chowned or chmodded by name. System mode switches on when /etc/piigate/config.json appears, so that file and
# the managed-settings entry are written last; a failure before them leaves system mode off.

RELEASE_URL = "https://github.com/DragonKing026/piigate/archive/refs/tags/v{version}.tar.gz"
ROOTWHY_URL = "https://github.com/DragonKing026/rootwhy/releases/download/v{version}/{name}"
# The rootwhy release the installer fetches when none is installed and none is given on the command line.
ROOTWHY_DEFAULT = "3.0.1"
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_ARCHIVE_FILES = 5000
MAX_USER_CONFIG = 1024 * 1024
MAX_SMALL = 64 * 1024  # user-dirs.dirs, a legacy project snapshot
MAX_BINARY = 64 * 1024 * 1024
VERSION_RE = re.compile(r"\d+(?:\.\d+){1,3}", re.ASCII)
SHA_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)
SNAPSHOT_NAME_RE = re.compile(r"([0-9a-f]{16})\.json", re.ASCII)
UID_RE = re.compile(r"\d{1,10}", re.ASCII)
POLICY_FILE = "usr/share/polkit-1/actions/io.github.dragonking026.piigate.project-add.policy"
WRAPPER_DIR = "usr/local/libexec/piigate"
WRAPPER_FILE = f"{WRAPPER_DIR}/project-add"
APP_ID = "io.github.dragonking026.piigate.settings"
DESKTOP_FILE = f"usr/share/applications/{APP_ID}.desktop"
OLD_DESKTOP_FILE = "usr/share/applications/piigate-settings.desktop"  # 1.1.1 and earlier: not matched by the window's app id
ICON_FILE = f"usr/share/icons/hicolor/scalable/apps/{APP_ID}.svg"
BACKUP_NAME = "config.json.przed-438"
# What the settings window needs (lib/piigate/gui: GTK 4 and libadwaita through PyGObject). The first package manager
# found, in this order: (binary, argv, extra env). `_install_deps` runs it (with RUNTIME_PACKAGES); nothing here goes through a shell.
GUI_PROBE = (
    "import gi\n"
    "gi.require_version('Gtk', '4.0')\n"
    "gi.require_version('Adw', '1')\n"
    "from gi.repository import Gtk, Adw\n"
)
GUI_PACKAGES = (
    ("/usr/bin/apt-get", ["/usr/bin/apt-get", "install", "-y", "--no-install-recommends", "python3-gi", "gir1.2-gtk-4.0", "gir1.2-adw-1"],
     {"DEBIAN_FRONTEND": "noninteractive"}),
    ("/usr/bin/dnf", ["/usr/bin/dnf", "install", "-y", "python3-gobject", "gtk4", "libadwaita"], {}),
    ("/usr/bin/pacman", ["/usr/bin/pacman", "-S", "--needed", "--noconfirm", "python-gobject", "gtk4", "libadwaita"], {}),
    ("/usr/bin/zypper", ["/usr/bin/zypper", "--non-interactive", "install", "python3-gobject", "typelib-1_0-Gtk-4_0", "typelib-1_0-Adw-1"], {}),
)  # fmt: skip
GUI_PACKAGES_HELP = ("Debian/Ubuntu: python3-gi gir1.2-gtk-4.0 gir1.2-adw-1; Fedora: python3-gobject gtk4 libadwaita; "
                     "Arch: python-gobject gtk4 libadwaita; openSUSE: python3-gobject typelib-1_0-Gtk-4_0 typelib-1_0-Adw-1")
# What `uninstall` leaves at /opt/piigate/current: Claude Code sessions started in system mode have this plugin's hooks
# loaded (the gate fails closed), and they run ${CLAUDE_PLUGIN_ROOT}/<file> on every tool call. With the directory gone
# every call is refused until /reload-plugins; so a stub with the same files, which allow and do nothing, stays.
# Keep the file list equal to the commands in hooks/hooks.json (a test compares them).
STUB_DIR = "removed"
STUB_VERSION = "0.0.0-removed"
STUB_HOOK = b"#!/bin/sh\nexit 0\n"
STUB_FILES = (
    ("hooks/run.sh", STUB_HOOK, 0o755),
    ("hooks/link.sh", STUB_HOOK, 0o755),
    ("bin/piigate", b"#!/bin/sh\necho 'piigate: system mode was removed' >&2\nexit 1\n", 0o755),
    (".claude-plugin/plugin.json", (json.dumps({
        "name": "piigate", "version": STUB_VERSION,
        "description": "piigate system mode was removed; this empty plugin only lets sessions opened before that keep running. "
                       "Run /reload-plugins, then remove /opt/piigate."}, indent=2) + "\n").encode(), 0o644),
)  # fmt: skip
# The entry points: POSIX trampolines in the repository (user mode starts them through any /bin/sh), but in the installed
# copy they start as `#!/bin/bash -p` — a /bin/sh would honour SHELLOPTS/PS4 from the user's environment before the
# trampoline can do anything (`noexec` = a hook that prints nothing). System mode needs /bin/bash anyway.
PINNED_SHEBANG = b"#!/bin/bash -p\n"
ENTRY_POINTS = ("hooks/run.sh", "hooks/link.sh", "bin/piigate")
REQUIRED = (*ENTRY_POINTS, ".claude-plugin/marketplace.json", "bin/piigate-admin", "lib/admin_main.py", "lib/system_main.py", "config.json",
            "install/system.sh", "install/piigate.policy", "install/project-add", f"install/{APP_ID}.desktop", "logo.svg")  # fmt: skip
IGNORED = shutil.ignore_patterns("__pycache__", "*.pyc", ".git", ".claude", ".superpowers")
# What the plugin itself runs (README "Requirements"), the same packages install/user.sh installs: added to the same
# package-manager call. uv is not packaged by Debian/Ubuntu and openSUSE: there it stays a note with the link.
RUNTIME_PACKAGES = {
    "/usr/bin/apt-get": ["ripgrep", "poppler-utils"],
    "/usr/bin/dnf": ["ripgrep", "poppler-utils", "uv"],
    "/usr/bin/pacman": ["ripgrep", "poppler", "uv"],
    "/usr/bin/zypper": ["ripgrep", "poppler-tools"],
}
RUNTIME_TOOLS = ("rg", "pdftotext", "uv")
UV_HELP = "uv is not packaged here — install it for your user: https://docs.astral.sh/uv/getting-started/installation/"


class InstallError(Exception):
    pass


@dataclass
class User:
    uid: int
    gid: int
    home: str


def _say(text: str) -> None:
    print(text, file=sys.stderr)


def _check_args(version: str, sha256: str | None = None, rootwhy_version: str = "") -> None:
    if not VERSION_RE.fullmatch(version):
        raise InstallError(f"{version!r}: not a release version (like 1.2.3)")
    if sha256 is not None and not SHA_RE.fullmatch(sha256):
        raise InstallError("the sha256 of the release must be 64 lowercase hex digits")
    if rootwhy_version and not VERSION_RE.fullmatch(rootwhy_version):
        raise InstallError(f"{rootwhy_version!r}: not a rootwhy release version")


# --- fetching --------------------------------------------------------------------------------------------------


def _download(url: str, limit: int) -> bytes:
    """The body of an https URL (tests replace this function: no network in them)."""
    if not url.startswith("https://"):
        raise InstallError(f"{url}: only https is allowed")
    try:
        with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 — https checked above
            data = response.read(limit + 1)
    except OSError as e:
        raise InstallError(f"{url}: download failed ({e})") from None
    if len(data) > limit:
        raise InstallError(f"{url}: larger than {limit} bytes")
    return data


def _extract(data: bytes, dest: Path) -> Path:
    """Unpacks a release archive (regular files and directories only, no absolute or `..` names); returns its single
    top-level directory."""
    dest.mkdir(mode=0o755, parents=True, exist_ok=True)
    top: set[str] = set()
    try:
        archive = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")  # noqa: SIM115
    except (tarfile.TarError, OSError, EOFError) as e:
        raise InstallError(f"the release archive is unreadable ({type(e).__name__})") from None
    with archive:
        members = archive.getmembers()
        if len(members) > MAX_ARCHIVE_FILES:
            raise InstallError("the release archive has too many entries")
        for m in members:
            parts = PurePosixPath(m.name).parts
            if not parts or PurePosixPath(m.name).is_absolute() or ".." in parts or "\0" in m.name:
                raise InstallError(f"the release archive has an unsafe name: {m.name!r}")
            if not (m.isreg() or m.isdir()):
                raise InstallError(f"the release archive has an entry that is neither a file nor a directory: {m.name!r}")
            top.add(parts[0])
        if len(top) != 1:
            raise InstallError("the release archive must have exactly one top-level directory")
        for m in members:
            target = dest.joinpath(*PurePosixPath(m.name).parts)
            if m.isdir():
                target.mkdir(mode=0o755, parents=True, exist_ok=True)
                continue
            target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            src = archive.extractfile(m)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o700 if m.mode & 0o111 else 0o600)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(src, out)
    return dest / next(iter(top))


def fetch_release(version: str, sha256: str, workdir: Path) -> Path:
    """Downloads the release tag archive, compares its sha256 with the argument (it is in the command, so the password
    dialog shows it) and unpacks it under `workdir`; returns the unpacked directory. Nothing else is touched."""
    _check_args(version, sha256)
    data = _download(RELEASE_URL.format(version=version), MAX_ARCHIVE)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise InstallError("sha256 mismatch: the downloaded release is not the one the command names — nothing was installed")
    return _extract(data, Path(workdir) / "release")


def check_tree(path: Path, owner: int | None = None) -> list[str]:
    """Problems that make a tree unfit to be copied or run by root: anything that is not a plain file or directory
    (symlinks, devices, FIFOs, sockets) and, when `owner` is given, a wrong owner or group/other write access."""
    path = Path(path)
    errors: list[str] = []

    def look(p: str, rel: str) -> None:
        try:
            st = os.lstat(p)
        except OSError as e:
            errors.append(f"{rel}: {e.strerror}")
            return
        kind = stat.S_IFMT(st.st_mode)
        if kind == stat.S_IFLNK:
            errors.append(f"{rel}: a symlink")
            return
        if kind not in (stat.S_IFREG, stat.S_IFDIR):
            errors.append(f"{rel}: not a regular file or directory")
            return
        if owner is not None and st.st_uid != owner:
            errors.append(f"{rel}: not owned by root")
        if owner is not None and st.st_mode & 0o022:
            errors.append(f"{rel}: writable by group or others")
        if kind == stat.S_IFDIR:
            try:
                names = sorted(os.listdir(p))
            except OSError as e:
                errors.append(f"{rel}: {e.strerror}")
                return
            for name in names:
                look(os.path.join(p, name), f"{rel}/{name}" if rel != "." else name)

    look(str(path), ".")
    if not errors and not path.is_dir():
        errors.append(".: not a directory")
    return errors[:20]


# --- files under root_prefix -----------------------------------------------------------------------------------


def _chown(path) -> None:
    os.chown(path, ROOT_UID, -1, follow_symlinks=False)


def _mkdirs(root: Path, rel: str, strict: bool = True) -> Path:
    """Creates `rel` under `root` (root-owned, 0755). Existing ancestors may be symlinks (`/opt` on ostree); with `strict`
    the final directory must be a real root-owned directory nobody else can write."""
    current = root
    for part in PurePosixPath(rel).parts:
        current = current / part
        try:
            os.mkdir(current, 0o755)
            os.chmod(current, 0o755)
            _chown(current)
        except FileExistsError:
            pass
    if strict and (why := _owned(current, stat.S_ISDIR)):
        raise InstallError(f"/{rel}: {why}")
    return current


def _write(root: Path, rel: str, data: bytes, mode: int) -> None:
    from . import admin

    directory = _mkdirs(root, str(PurePosixPath(rel).parent), strict=False)
    admin._atomic_write(directory, PurePosixPath(rel).name, data, mode)  # temp file, rename, never through a symlink


def _read_root(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise InstallError(f"{path}: not a regular file")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise InstallError(f"{path}: too large")
    return data


@contextlib.contextmanager
def _system_dir(root: Path):
    """piigate-admin's writer works on `config.SYSTEM_DIR`; point it (and the expected owner) at this installation."""
    saved = config.SYSTEM_DIR, config.SYSTEM_OWNER_UID
    config.SYSTEM_DIR, config.SYSTEM_OWNER_UID = root / "etc/piigate", ROOT_UID
    try:
        yield
    finally:
        config.SYSTEM_DIR, config.SYSTEM_OWNER_UID = saved


def _is_executable(rel: PurePosixPath) -> bool:
    """Programs get 0755. A `.bash` file is started by its POSIX trampoline through bash, never executed itself: it stays
    0644, so it is not found as a command (Claude Code puts the plugin's bin/ in the Bash tool's PATH)."""
    parts = rel.parts
    if rel.suffix == ".bash":
        return False
    if parts[:1] == ("bin",):
        return True
    return parts[:1] in (("hooks",), ("install",)) and (rel.suffix == ".sh" or rel.name == "project-add")


def _pinned(data: bytes) -> bytes:
    """`data` with its first line replaced by PINNED_SHEBANG (a script without a `#!` line gets it prepended)."""
    if data.startswith(b"#!"):
        data = data.split(b"\n", 1)[1] if b"\n" in data else b""
    return PINNED_SHEBANG + data


def _pin_shebangs(tree: Path) -> list[str]:
    """The installed entry points start as `/bin/bash -p` (PINNED_SHEBANG); returns the ones rewritten. Written through
    a temp file and rename (never through a symlink), 0755, root-owned."""
    from . import admin

    fixed = []
    for rel in ENTRY_POINTS:
        path = tree / rel
        data = _read_root(path, MAX_SMALL)
        if data.startswith(PINNED_SHEBANG):
            continue
        admin._atomic_write(path.parent, path.name, _pinned(data), 0o755)
        _chown(path)
        fixed.append(rel)
    return fixed


def _install_tree(src: Path, root: Path, version: str) -> Path:
    """Copies the verified tree to opt/piigate/<version> (a plain copy, root-owned, directories 0755, files 0644,
    programs 0755), checks the result and moves it into place."""
    base = _mkdirs(root, "opt/piigate")
    tmp = base / f".{version}.{secrets.token_hex(4)}.tmp"
    try:
        shutil.copytree(src, tmp, symlinks=False, ignore=IGNORED)
        for dirpath, dirnames, filenames in os.walk(tmp, followlinks=False):
            os.chmod(dirpath, 0o755)
            _chown(dirpath)
            for name in filenames:
                p = os.path.join(dirpath, name)
                rel = PurePosixPath(os.path.relpath(p, tmp))
                os.chmod(p, 0o755 if _is_executable(rel) else 0o644)
                _chown(p)
            dirnames.sort()
        _pin_shebangs(tmp)
        if problems := check_tree(tmp, owner=ROOT_UID):
            raise InstallError("the installed copy is not trustworthy: " + "; ".join(problems[:5]))
        dest = base / version
        if os.path.lexists(dest):
            shutil.rmtree(dest)  # a leftover of an earlier run, or the rollback copy of the very version being reinstalled
        os.rename(tmp, dest)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return dest


def _flip_current(root: Path, version: str) -> None:
    link = root / "opt/piigate/current"
    tmp = root / f"opt/piigate/.current.{secrets.token_hex(4)}"
    os.symlink(version, tmp)  # relative: the same link works under a test prefix
    os.lchown(tmp, ROOT_UID, -1)
    os.rename(tmp, link)


def _write_stub(root: Path) -> None:
    """The stub plugin at opt/piigate/removed, `current` → removed (see STUB_FILES)."""
    dest = root / "opt/piigate" / STUB_DIR
    if os.path.lexists(dest):
        shutil.rmtree(dest)
    for rel in {str(PurePosixPath(r).parent) for r, _, _ in STUB_FILES}:
        _mkdirs(root, f"opt/piigate/{STUB_DIR}/{rel}", strict=False)
    for rel, data, mode in STUB_FILES:
        _write(root, f"opt/piigate/{STUB_DIR}/{rel}", data, mode)
        _chown(dest / rel)
    for dirpath, _, _ in os.walk(dest, followlinks=False):
        _chown(dirpath)
    _flip_current(root, STUB_DIR)


def _current_version(root: Path) -> str | None:
    try:
        return os.path.basename(os.readlink(root / "opt/piigate/current"))
    except OSError:
        return None


def _sync(root: Path, rel: str, data: bytes, mode: int) -> bool:
    """Writes `rel` unless it already has exactly this content and mode; True when it wrote."""
    path = root / rel
    try:
        st = os.lstat(path)
        if stat.S_ISREG(st.st_mode) and st.st_uid == ROOT_UID and stat.S_IMODE(st.st_mode) == mode and _read_root(path, MAX_SMALL) == data:
            return False
    except (OSError, InstallError):
        pass
    _write(root, rel, data, mode)
    return True


def _install_support_files(root: Path, tree: Path) -> list[str]:
    """polkit policy, the root-owned wrapper polkit is pointed at (a stable regular file: not a path through `current`),
    the settings launcher and its icon — all from the verified copy. Only what is missing or differs is written; returns
    those. The launcher of 1.1.1 (an old name) is removed when it is a root-owned regular file."""
    items = ((POLICY_FILE, "install/piigate.policy", 0o644), (WRAPPER_FILE, "install/project-add", 0o755),
             (DESKTOP_FILE, f"install/{APP_ID}.desktop", 0o644), (ICON_FILE, "logo.svg", 0o644))  # fmt: skip
    written = [rel for rel, src, mode in items if _sync(root, rel, _read_root(tree / src, MAX_SMALL), mode)]
    if _remove_old_desktop(root):
        written.append(OLD_DESKTOP_FILE)
    if written and str(root) == "/":
        _refresh_caches()
    return written


def _remove_old_desktop(root: Path) -> bool:
    """Removes the 1.1.1 launcher; only a root-owned regular file (a symlink or anything else is left alone)."""
    path = root / OLD_DESKTOP_FILE
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != ROOT_UID:
            return False
        os.unlink(path)
    except OSError:
        return False
    return True


def _refresh_caches() -> None:
    """Best effort, never fatal: icon and desktop caches, fixed paths and PATH, no shell."""
    import subprocess

    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    for argv in (["/usr/bin/gtk-update-icon-cache", "-q", "-t", "-f", "/usr/share/icons/hicolor"],
                 ["/usr/bin/update-desktop-database", "-q", "/usr/share/applications"]):  # fmt: skip
        if os.path.exists(argv[0]):
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               timeout=30, check=False)  # fmt: skip


def _real_root(root: Path) -> bool:
    """Only the real root gets the package manager; tests build a fake tree elsewhere."""
    return str(root) == "/"


def _gui_ok() -> bool:
    """True when the system Python can import GTK 4 and libadwaita. Imports only: it never opens a display."""
    import subprocess

    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
    try:
        done = subprocess.run(["/usr/bin/python3", "-I", "-c", GUI_PROBE], env=env, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=60, check=False)  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _runtime_missing() -> list[str]:
    """The tools of RUNTIME_TOOLS not found: rg and pdftotext in the system directories; uv also in the user's own
    ~/.local/bin and ~/.cargo/bin (its own installer puts it there, and the MCP server runs as that user)."""
    system_path = "/usr/bin:/usr/local/bin:/bin"
    home = None
    if os.geteuid() != 0:  # `piigate status` as the user
        home = os.path.expanduser("~")
    else:
        with contextlib.suppress(InstallError):
            home = (user := _current_user()) and user.home
    uv_path = system_path + (f":{home}/.local/bin:{home}/.cargo/bin" if home else "")
    return [t for t in RUNTIME_TOOLS if shutil.which(t, path=uv_path if t == "uv" else system_path) is None]


def _install_deps() -> None:
    """Installs what is missing through the system package manager in ONE call (the output goes to the terminal): the
    settings window's GTK 4, libadwaita and PyGObject and the plugin's ripgrep, poppler and uv — the same packages
    install/user.sh installs. Raises InstallError — before anything of piigate is written — when it cannot; uv where it
    is not packaged is only a note."""
    import subprocess

    if _gui_ok() and not _runtime_missing():
        return
    manual = (f"install the packages by hand ({GUI_PACKAGES_HELP}; and ripgrep, poppler, uv) and run the installer again")
    for binary, argv, extra in GUI_PACKAGES:
        if not os.path.exists(binary):
            continue
        argv = [*argv, *RUNTIME_PACKAGES[binary]]
        _say(f"installing the system packages: {' '.join(argv)}")
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", **extra}
        try:
            done = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, timeout=900, check=False)
        except (OSError, subprocess.SubprocessError) as e:
            raise InstallError(f"{os.path.basename(binary)} failed ({type(e).__name__}), nothing installed — {manual}") from None
        if done.returncode != 0:
            raise InstallError(f"{os.path.basename(binary)} exited with {done.returncode}, nothing installed — {manual}")
        if not _gui_ok():
            raise InstallError(f"GTK 4 and libadwaita are still not importable after {os.path.basename(binary)}, nothing installed — {manual}")
        still = _runtime_missing()
        if [t for t in still if t != "uv"]:
            raise InstallError(f"{', '.join(still)} still missing after {os.path.basename(binary)}, nothing installed — {manual}")
        if still:
            _say(UV_HELP)
        return
    raise InstallError(f"no known package manager (apt-get, dnf, pacman, zypper), nothing installed — {manual}")


def _managed_bytes() -> bytes:
    return (json.dumps(managed_settings(), indent=2) + "\n").encode("utf-8")


# --- rootwhy -----------------------------------------------------------------------------------------------------


def _rootwhy_ok(root: Path) -> bool:
    """An existing rootwhy stays (it is a shared tool) when it passes the very check `status` runs: root's regular 0755 file."""
    return _owned(root / "usr/local/bin/rootwhy", stat.S_ISREG, ROOTWHY_MODE) is None


def _fetch_rootwhy(version: str) -> dict[str, bytes]:
    """rootwhy (and rootwhy-gtk when the release has it), each verified against that release's SHA256SUMS."""
    sums_text = _download(ROOTWHY_URL.format(version=version, name="SHA256SUMS"), MAX_SMALL).decode("utf-8", "replace")
    sums: dict[str, str] = {}
    for line in sums_text.splitlines():
        parts = line.split()
        if len(parts) == 2 and SHA_RE.fullmatch(parts[0]):
            sums[parts[1].lstrip("*")] = parts[0]
    arch = os.uname().machine
    found = {}
    for name in ("rootwhy", "rootwhy-gtk"):
        # rootwhy 3 publishes one binary per architecture (rootwhy-linux-x86_64); rootwhy 2 had a single `rootwhy`
        asset = next((a for a in (f"{name}-linux-{arch}", name) if a in sums), None)
        if asset is None:
            if name == "rootwhy":
                raise InstallError(f"the rootwhy release has no rootwhy for {arch} in its SHA256SUMS")
            continue
        data = _download(ROOTWHY_URL.format(version=version, name=asset), MAX_BINARY)
        if hashlib.sha256(data).hexdigest() != sums[asset]:
            raise InstallError(f"{asset}: sha256 differs from the release's SHA256SUMS")
        found[name] = data
    return found


# --- the user's files (hostile ground: every component O_NOFOLLOW, through fds) -----------------------------------


def _current_user() -> User | None:
    """The human behind sudo or pkexec: SUDO_UID, else PKEXEC_UID (system.sh asks through pkexec when started without
    root; pkexec clears the environment and sets it itself) — a plain integer, else refuse → passwd. None when neither."""
    name = "SUDO_UID" if os.environ.get("SUDO_UID") else "PKEXEC_UID"
    raw = os.environ.get(name)
    if not raw:
        return None
    if not UID_RE.fullmatch(raw):
        raise InstallError(f"{name} is not a plain integer — refusing to guess whose configuration to migrate")
    if int(raw) == 0:
        return None
    try:
        entry = pwd.getpwuid(int(raw))
    except KeyError:
        raise InstallError(f"no passwd entry for uid {raw}") from None
    return User(entry.pw_uid, entry.pw_gid, entry.pw_dir)


def _open_user_dir(user: User, parts: tuple[str, ...], create: bool = False) -> int:
    """fd of `<home>/<parts…>`; each component after the home is opened O_NOFOLLOW (a symlink raises OSError). Created
    directories (0700) are given to the user through their fd."""
    fd = os.open(user.home, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in parts:
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o700, dir_fd=fd)
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.fchown(nxt, user.uid, user.gid)
            os.close(fd)
            fd = nxt
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_fd_file(name: str, dir_fd: int, limit: int, what: str, uid: int | None = None) -> bytes:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.EMLINK):
            raise InstallError(f"{what}: a symlink — refused") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InstallError(f"{what}: not a regular file")
        if st.st_nlink != 1:
            raise InstallError(f"{what}: has several hard links — refused (it could be a root-only file under another name)")
        if uid is not None and st.st_uid != uid:
            raise InstallError(f"{what}: not owned by the user — refused")
        if st.st_size > limit:
            raise InstallError(f"{what}: larger than {limit} bytes")
        data = os.read(fd, limit + 1)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise InstallError(f"{what}: larger than {limit} bytes")
    return data


def _read_user_file(user: User, parts: tuple[str, ...], limit: int, what: str) -> bytes | None:
    """The file's bytes, None when it (or a directory above it) does not exist."""
    try:
        dir_fd = _open_user_dir(user, parts[:-1])
    except FileNotFoundError:
        return None
    except OSError as e:
        if e.errno in (errno.ELOOP, errno.ENOTDIR):
            raise InstallError(f"{what}: a symlink or not a directory on the way — refused") from None
        raise
    try:
        return _read_fd_file(parts[-1], dir_fd, limit, what, user.uid)
    except FileNotFoundError:
        return None
    finally:
        os.close(dir_fd)


def _user_dir_exists(user: User, parts: tuple[str, ...]) -> bool:
    try:
        fd = _open_user_dir(user, parts)
    except OSError:
        return False
    try:
        return os.fstat(fd).st_uid == user.uid
    finally:
        os.close(fd)


def resolve_documents(user: User, requested: str = "") -> str:
    """`paths.documents` for system mode. `requested` (argv `--documents`, shown in the password dialog) must be an absolute
    path inside the user's home (no `..`, no symlink on the way) naming a directory the user owns — else InstallError.
    Without it: `<home>/Documents` when that is such a directory, else "". Never read from files in the user's home."""
    home = user.home.rstrip("/")
    value = requested or home + "/Documents"
    sane = os.path.isabs(value) and os.path.normpath(value) == value.rstrip("/") and "\0" not in value and "\n" not in value
    parts = tuple(PurePosixPath(value[len(home) + 1 :]).parts) if value.startswith(home + "/") else ()
    if sane and parts and _user_dir_exists(user, parts):
        return value
    if requested:
        raise InstallError(f"--documents {requested!r}: must be an existing directory of yours inside {home}, without symlinks or `..`")
    return ""


# --- migration -------------------------------------------------------------------------------------------------


def _is_unknown(key: str) -> bool:
    from . import schema

    return key not in schema._BY_KEY


def _split_unknown(cfg: dict, prefix: str = "") -> tuple[dict, list[str]]:
    """(the settings the schema knows, the dotted names of the others); `_*` keys are comments and stay."""
    from . import schema

    kept, unknown = {}, []
    for k, v in cfg.items():
        key = f"{prefix}{k}"
        if k.startswith("_"):
            kept[k] = v
        elif isinstance(v, dict) and not (key in schema._BY_KEY and schema._BY_KEY[key].kind == "dict"):
            sub, sub_unknown = _split_unknown(v, key + ".")
            unknown += sub_unknown
            if sub:
                kept[k] = sub
        elif _is_unknown(key):
            unknown.append(key)
        else:
            kept[k] = v
    return kept, unknown


def _split_loosening(known: dict) -> tuple[dict, list[str]]:
    """(the settings that do not loosen protection against the shipped defaults, the others as `key = value` lines).
    Fail-closed through `schema.is_loosening`; values equal to the default are simply not needed. A list that only adds
    (`adds`) is migrated as defaults ∪ the user's list (defaults first, as `config.tighten` merges an overlay): the user's
    own entries are kept, and only the default entries the user had removed are reported."""
    from . import schema

    defaults = json.loads(config.DEFAULT_CONFIG.read_text(encoding="utf-8"))
    known_keys = schema.by_key()
    kept: dict = {}
    loosening = []
    for key, value in schema._flatten(known):
        old = schema.get(defaults, key)
        if value == old:
            continue
        s = known_keys.get(key)
        if s is not None and s.direction == "adds" and isinstance(old, list) and isinstance(value, list):
            merged = list(old) + [x for x in value if x not in old]
            if merged != old:
                kept = schema.set_(kept, key, merged)
            if removed := [x for x in old if x not in value]:
                loosening.append(f"{key}: removes default entries {json.dumps(removed, ensure_ascii=False)[:120]}")
            continue
        if schema.is_loosening(key, old, value):
            loosening.append(f"{key} = {json.dumps(value, ensure_ascii=False)[:120]}")
        else:
            kept = schema.set_(kept, key, value)
    return kept, loosening


def _parse_user_config(raw: bytes) -> dict:
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise InstallError("the user configuration is not valid JSON — fix or move it, then run the installer again") from None
    if not isinstance(data, dict):
        raise InstallError("the user configuration is not a JSON object")
    return data


def _migrate_bytes(raw: bytes) -> tuple[dict, list[str]]:
    """The user's configuration (read by `install` through `_read_user_file`: O_NOFOLLOW on every component, regular file,
    owned by the user, ≤ 1 MiB) → (its content, a report). Keys unknown to the schema stay in the returned content and are
    reported (nothing is lost: `install` keeps them out of the system file, which the schema would refuse, and in the
    backup)."""
    cfg = _parse_user_config(raw)
    _, unknown = _split_unknown(cfg)
    return cfg, [f"unknown setting (kept in {BACKUP_NAME}, not in the system file): {k}" for k in unknown]


def _legacy_snapshots(user: User) -> tuple[list[tuple[str, dict]], list[str]]:
    """The user's approved project snapshots (~/.local/share/piigate/projects/<key>.json) that are fit to become root's."""
    from . import FilterError, project

    found: list[tuple[str, dict]] = []
    report: list[str] = []
    try:
        dir_fd = _open_user_dir(user, (".local", "share", "piigate", "projects"))
    except FileNotFoundError:
        return found, report
    except OSError:
        return found, ["legacy project snapshots: the directory is not usable (symlink?) — skipped"]
    try:
        names = sorted(os.listdir(dir_fd))
        for name in names:
            m = SNAPSHOT_NAME_RE.fullmatch(name)
            if not m:
                if name.endswith(".json") and name != "verified.json":
                    report.append(f"snapshot {name[:40]!r}: not a project key — skipped")
                continue
            try:
                data = json.loads(_read_fd_file(name, dir_fd, MAX_SMALL, name, user.uid).decode("utf-8"))
                path = data["path"]
                if not isinstance(path, str) or not os.path.isabs(path) or project._key(path) != m.group(1):
                    raise ValueError("the key does not match the project path")
                found.append((path, project.validate(data["approved"], name)))
            except (InstallError, OSError, ValueError, KeyError, TypeError, UnicodeDecodeError, FilterError, RecursionError) as e:
                report.append(f"snapshot {name}: skipped ({type(e).__name__})")
    finally:
        os.close(dir_fd)
    return found, report


class AdminLimit(Exception):
    pass


def _write_snapshots(snapshots: list[tuple[str, dict]], report: list[str]) -> None:
    """Into etc/piigate/projekty/. A snapshot root already has is UNIONED with the user's (nothing is ever dropped)."""
    from . import FilterError, admin, project

    with admin._locked():
        for path, approved in snapshots:
            try:
                existing = admin._read_snapshot(path)
                merged = approved if existing is None else project.validate(project.total(existing, approved), "union")
                if existing is None and admin._project_count() >= admin.MAX_PROJECTS:
                    raise AdminLimit
                admin._write_snapshot(path, merged)
            except (admin.AdminError, FilterError, AdminLimit) as e:
                report.append(f"snapshot of {os.path.basename(path)}: not migrated ({type(e).__name__})")


def _write_user_config_backup(user: User, raw: bytes) -> str:
    """A copy of the original user configuration next to it (owner: the user), never overwriting: .przed-438, .przed-438.1…"""
    dir_fd = _open_user_dir(user, (".config", "piigate"))
    try:
        for n in range(100):
            name = BACKUP_NAME if n == 0 else f"{BACKUP_NAME}.{n}"
            try:
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
            except FileExistsError:
                continue
            try:
                os.fchown(fd, user.uid, user.gid)
                os.write(fd, raw)
                os.fsync(fd)
            finally:
                os.close(fd)
            return name
        raise InstallError(f"too many {BACKUP_NAME} copies")
    finally:
        os.close(dir_fd)


def _remove_user_config(user: User) -> None:
    """The original is retired (the system file replaces it; a leftover overlay could only tighten anyway)."""
    dir_fd = _open_user_dir(user, (".config", "piigate"))
    try:
        os.unlink("config.json", dir_fd=dir_fd)
    except FileNotFoundError:
        pass
    finally:
        os.close(dir_fd)


def _write_system_config(cfg: dict, uid: int, description: str) -> str:
    """etc/piigate/config.json, written directly by root under the helper's lock. Not through `set` (it refuses without the
    file); the journal gets a `migration` entry with the sha256 so `status` finds the file consistent."""
    from . import admin

    try:
        with admin._locked():
            admin._check_config(cfg)
            data = admin._json_bytes(cfg)
            admin._record(b"{}\n", description, [], uid, {"type": "migration", "sha256": hashlib.sha256(data).hexdigest()})
            admin._atomic_write(config.SYSTEM_DIR, "config.json", data, 0o644)
    except admin.AdminError as e:
        raise InstallError(str(e)) from None
    return hashlib.sha256(data).hexdigest()


# --- install / update / uninstall ----------------------------------------------------------------------------------


def _require_root() -> None:
    if os.geteuid() != ROOT_UID:
        raise InstallError("must run as root (piigate system, through sudo)")


def _release(version: str, sha256: str, source: Path | None, workdir: Path) -> Path:
    tree = Path(source) if source is not None else fetch_release(version, sha256, workdir)
    if problems := check_tree(tree):
        raise InstallError("the release is not a plain tree: " + "; ".join(problems[:5]))
    for rel in REQUIRED:
        if not (tree / rel).is_file():
            raise InstallError(f"the release has no {rel}")
    return tree



def install(version: str, sha256: str, rootwhy_version: str = "", root_prefix: Path = Path("/"), *,
            source: Path | None = None, user: User | None = None, documents: str = "") -> int:  # fmt: skip
    """First installation. `source`: an already verified, unpacked release (system.sh gives it); else it is downloaded and
    compared with `sha256`. `user`: the human whose configuration is migrated (default: SUDO_UID). `documents`: the value
    of `paths.documents` (argv `--documents`)."""
    root = Path(root_prefix)
    workdir = Path(tempfile.mkdtemp(prefix="piigate-install-"))
    try:
        _require_root()
        _check_args(version, sha256, rootwhy_version)
        if user is None:
            user = _current_user()
        if os.path.lexists(root / "etc/piigate/config.json"):
            raise InstallError("system mode is already installed — use `piigate system update` (the same version repairs a damaged installation)")
        if documents and user is None:
            raise InstallError("--documents needs a user (run through sudo)")
        need_rootwhy = not _rootwhy_ok(root)
        tree = _release(version, sha256, source, workdir)
        rootwhy = _fetch_rootwhy(rootwhy_version or ROOTWHY_DEFAULT) if need_rootwhy else {}
        report: list[str] = []
        # everything that can fail on the user's data is read and checked before the first change
        cfg, raw = {}, None
        if user is not None:
            raw = _read_user_file(user, (".config", "piigate", "config.json"), MAX_USER_CONFIG, "the user configuration")
            if raw is not None:
                cfg, notes = _migrate_bytes(raw)
                report += notes
        known, _ = _split_unknown(cfg)
        from . import admin, schema

        try:  # types and values first: an invalid one aborts here; it is never mistaken for a loosening and dropped
            admin._check_config(known)  # schema (with the ReDoS probe) and the helper's path rules
        except admin.AdminError as e:
            raise InstallError(f"the user configuration is invalid, nothing installed: {e}") from None
        known, loosening = _split_loosening(known)
        documents = resolve_documents(user, documents) if user is not None else ""
        if documents:
            known.setdefault("paths", {})["documents"] = documents
        try:
            admin._check_config(known)
        except admin.AdminError as e:
            raise InstallError(f"the migrated configuration is invalid, nothing installed: {e}") from None
        snapshots, snapshot_notes = _legacy_snapshots(user) if user is not None else ([], [])
        report += snapshot_notes
        if _real_root(root):  # after every check, before piigate's first change: a refused install adds no packages
            _install_deps()
        # changes: code, rootwhy, polkit, current, snapshots, config.json (system mode on) and AT ONCE the managed entry
        with _system_dir(root):
            dest = _install_tree(tree, root, version)
            if need_rootwhy:
                for name, data in rootwhy.items():
                    _write(root, f"usr/local/bin/{name}", data, 0o755)
            _mkdirs(root, "usr/local/bin")
            _mkdirs(root, "etc/claude-code/managed-settings.d")
            _install_support_files(root, dest)
            _flip_current(root, version)
            stub = root / "opt/piigate" / STUB_DIR
            if os.path.lexists(stub):  # what an earlier uninstall left
                shutil.rmtree(stub)
            _mkdirs(root, "etc/piigate/projekty", strict=False)
            _write_snapshots(snapshots, report)
            if raw is not None and user is not None:
                report.append(f"your configuration is kept as ~/.config/piigate/{_write_user_config_backup(user, raw)}")
            migrated = sum(1 for _ in schema._flatten(known))
            _write_system_config(known, user.uid if user else 0, f"installation: {migrated} setting(s) migrated")
            _write(root, MANAGED_FILE, _managed_bytes(), 0o644)  # nothing may fail between these two writes except the writes
            if raw is not None and user is not None:
                try:  # last, and never fatal: the installation is complete without it
                    _remove_user_config(user)
                except (OSError, InstallError) as e:
                    report.append(f"could not retire ~/.config/piigate/config.json ({type(e).__name__}): remove or rename it yourself")
        _say(f"piigate {version} installed. paths.documents = {documents or '(empty: ~/Documents)'}")
        for key, value in schema._flatten(known):
            _say(f"  migrated: {key} = {json.dumps(value, ensure_ascii=False)[:120]}")
        if loosening:
            _say("  not migrated — loosen protection; re-apply in the settings window (they stay in the .przed-438 copy):")
            for line in loosening:
                _say(f"    {line}")
        for line in report:
            _say(f"  {line}")
        return 0
    except (InstallError, OSError) as e:
        _say(f"piigate system install: {e if isinstance(e, InstallError) else f'{type(e).__name__}: {e.strerror or e}'}")
        return 1
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _check_config_for(root: Path, version: str) -> None:
    """update: the current /etc/piigate/config.json must be valid for the version being installed — this process IS that
    version's installer (system.sh runs lib/system_main.py from the verified release), so its schema is the new one. A
    configuration it rejects would make every hook deny; refuse before anything is copied or `current` moves."""
    from . import schema

    try:
        data = json.loads(_read_root(root / "etc/piigate/config.json", MAX_USER_CONFIG).decode("utf-8"))
        errors = schema.validate(data, probe=False) if isinstance(data, dict) else ["a JSON object expected"]
    except (OSError, InstallError) as e:
        errors = [f"unreadable: {type(e).__name__}" if isinstance(e, OSError) else str(e)]
    except (ValueError, RecursionError):
        errors = ["not valid JSON"]
    if errors:
        raise InstallError(
            f"/etc/piigate/config.json is not valid for piigate {version} ({'; '.join(errors[:3])}) — nothing changed. "
            "Fix it in the settings window or restore a history copy (README, System install), then update again"
        )


def update(version: str, sha256: str, root_prefix: Path = Path("/"), *, source: Path | None = None) -> int:
    """A new version: copy, check, flip `current` atomically, refresh the managed entry and support files only when they
    differ. The previous version stays (rollback); older ones go. No migration, no rootwhy. The same version as the
    installed one is a REPAIR: nothing is downloaded; the managed entry, polkit policy, wrapper and launcher are recreated
    from the installed copy when missing or different."""
    root = Path(root_prefix)
    workdir = Path(tempfile.mkdtemp(prefix="piigate-update-"))
    try:
        _require_root()
        _check_args(version, sha256)
        if not os.path.lexists(root / "etc/piigate/config.json"):
            raise InstallError("system mode is not installed — run install/system.sh install from a fresh clone of the release tag")
        old = _current_version(root)
        if _real_root(root):
            _install_deps()  # also the repair path: `status` points here
        with _system_dir(root):
            if old == version:
                dest = root / "opt/piigate" / version
                if problems := check_tree(dest, owner=ROOT_UID):
                    raise InstallError("the installed copy is not trustworthy: " + "; ".join(problems[:5]))
                fixed = [f"opt/piigate/{version}/{rel}" for rel in _pin_shebangs(dest)]
                fixed += _install_support_files(root, dest)
                if _sync(root, MANAGED_FILE, _managed_bytes(), 0o644):
                    fixed.append(MANAGED_FILE)
                _say(f"piigate {version} is already installed" + (f" — repaired: {', '.join(fixed)}" if fixed else " — nothing to repair"))
                return 0
            _check_config_for(root, version)
            tree = _release(version, sha256, source, workdir)
            dest = _install_tree(tree, root, version)
            _install_support_files(root, dest)
            _flip_current(root, version)
            _sync(root, MANAGED_FILE, _managed_bytes(), 0o644)
        base = root / "opt/piigate"
        for entry in sorted(os.listdir(base)):
            if entry in (version, old, "current") or not VERSION_RE.fullmatch(entry):
                continue
            if stat.S_ISDIR(os.lstat(base / entry).st_mode):
                shutil.rmtree(base / entry, ignore_errors=True)
        _say(f"piigate updated: {old or '?'} -> {version} (the previous version stays for rollback)")
        return 0
    except (InstallError, OSError) as e:
        _say(f"piigate system update: {e if isinstance(e, InstallError) else f'{type(e).__name__}: {e.strerror or e}'}")
        return 1
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _restore_user_config(user: User, data: bytes) -> str:
    dir_fd = _open_user_dir(user, (".config", "piigate"), create=True)
    try:
        try:
            fd = os.open("config.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=dir_fd)
        except FileExistsError:
            return "the user already has a configuration — the system one is only in the kept /etc copy"
        try:
            os.fchown(fd, user.uid, user.gid)
            os.fchmod(fd, 0o644)
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        return "the system configuration was written back to ~/.config/piigate/config.json"
    finally:
        os.close(dir_fd)


def uninstall(root_prefix: Path = Path("/"), *, user: User | None = None) -> int:
    """Reverse order: the managed entry first (so the plugin stops being forced), then the configuration goes back to the
    user (only if they have none) and /etc/piigate is renamed (history kept, system mode off), then polkit, wrapper,
    launcher and /opt/piigate. rootwhy stays."""
    root = Path(root_prefix)
    try:
        _require_root()
        if user is None:
            user = _current_user()
        base = root / "opt/piigate"
        if os.path.lexists(base) and (stat.S_ISLNK(os.lstat(base).st_mode) or not stat.S_ISDIR(os.lstat(base).st_mode)):
            raise InstallError("/opt/piigate is not a real directory — refusing to remove it")
        Path(root / MANAGED_FILE).unlink(missing_ok=True)
        etc = root / "etc/piigate"
        note = "no user known (not run through sudo): the system configuration stays in the kept /etc copy"
        if user is not None:
            try:
                note = _restore_user_config(user, _read_root(etc / "config.json", MAX_USER_CONFIG))
            except (OSError, InstallError) as e:
                note = f"the configuration could not be written back ({type(e).__name__}); it stays in the kept /etc copy"
        kept = None
        if os.path.lexists(etc):
            stamp = time.strftime("%Y%m%d-%H%M%S")
            kept = root / f"etc/piigate.uninstalled-{stamp}"
            n = 1
            while os.path.lexists(kept):
                n += 1
                kept = root / f"etc/piigate.uninstalled-{stamp}-{n}"
            os.rename(etc, kept)
        for rel in (POLICY_FILE, WRAPPER_FILE, DESKTOP_FILE, OLD_DESKTOP_FILE, ICON_FILE):
            Path(root / rel).unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            os.rmdir(root / WRAPPER_DIR)
        if os.path.lexists(base):
            for entry in os.listdir(base):
                if os.path.islink(base / entry) or not os.path.isdir(base / entry):
                    os.unlink(base / entry)
                else:
                    shutil.rmtree(base / entry)
        _write_stub(root)
        _say("piigate system mode removed (rootwhy stays).")
        _say(f"  {note}")
        if kept is not None:
            _say(f"  history and settings kept in /{kept.relative_to(root)}")
        if user is not None and os.path.lexists(Path(user.home) / ".config/piigate" / BACKUP_NAME):
            _say(f"  ~/.config/piigate/{BACKUP_NAME} holds your settings from before the installation (including those that were not "
                 f"migrated); to go back to them: mv ~/.config/piigate/{BACKUP_NAME} ~/.config/piigate/config.json (replaces the file there)")  # fmt: skip
        _say("  Claude Code sessions opened while system mode was on still run its hooks: an empty plugin stays in /opt/piigate "
             "so they keep working. Run /reload-plugins in each of them (or restart them), then: sudo rm -r /opt/piigate")  # fmt: skip
        return 0
    except (InstallError, OSError) as e:
        _say(f"piigate system uninstall: {e if isinstance(e, InstallError) else f'{type(e).__name__}: {e.strerror or e}'}")
        return 1
