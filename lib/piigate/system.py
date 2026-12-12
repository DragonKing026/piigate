"""Installation checks of the system mode: what `piigate status` prints and the settings window's "Stan" block shows.

Read-only. Every path is built under `root_prefix` (tests build a fake tree there); the expected owner is `ROOT_UID`
(tests override it with their own uid). A check never raises: a missing or unreadable file is a failed check.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from . import config

ROOT_UID = 0  # the owner of every file the checks look at; tests override it
MAX_READ = 4 * 1024 * 1024
MANAGED_FILE = "etc/claude-code/managed-settings.d/50-piigate.json"
# Variables that would let the user (or the model) run code inside the hooks' interpreter, pinned empty by the managed entry.
PINNED_ENV = ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "BASH_ENV", "ENV")


# Directories whose write access would let someone replace the installed files.
PARENT_DIRS = ("opt/piigate", "etc/claude-code/managed-settings.d", "usr/local/bin")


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
    return any(os.path.lexists(root / p) for p in ("etc/piigate", MANAGED_FILE, "opt/piigate"))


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
        _file_check(root / "usr/local/bin/rootwhy", "/usr/local/bin/rootwhy", stat.S_ISREG, 0o755),
    ]
    if (overlay := _overlay_check()) is not None:
        out.append(overlay)
    return out
