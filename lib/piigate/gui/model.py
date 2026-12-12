"""The settings window without a toolkit (stdlib only — the tests run without `gi`): edit state, operations for the root
helper, differences, history and the restore plan, bilingual texts. Everything read from /etc/piigate is read the way
the gate does: bounded, non-blocking, a regular root-owned file. The window never writes a file."""

import copy
import json
import os
import re
import stat

from piigate import admin, config, consent, project, schema

MAX_BYTES = 2 * 1024 * 1024  # a journal may exceed admin.MAX_JOURNAL by one line

# --- texts (pl / en) -----------------------------------------------------------------------------------------

TEXTS: dict[str, dict[str, str]] = {
    "title": {"pl": "piigate — ustawienia", "en": "piigate — settings"},
    "history": {"pl": "Historia zmian", "en": "Change history"},
    "saves": {"pl": "Zapisy", "en": "Saves"},
    "state": {"pl": "Stan", "en": "Status"},
    "search": {"pl": "Szukaj ustawienia…", "en": "Search settings…"},
    "unsaved": {"pl": "Niezapisane zmiany: {n}", "en": "Unsaved changes: {n}"},  # {n} = "3 settings"
    "show_diff": {"pl": "Pokaż różnice", "en": "Show differences"},
    "discard": {"pl": "Odrzuć", "en": "Discard"},
    "save": {"pl": "Zapisz… 🔑", "en": "Save… 🔑"},
    "cancel": {"pl": "Anuluj", "en": "Cancel"},
    "save_n": {"pl": "Zapisać zmiany: {n}?", "en": "Save changes: {n}?"},  # {n} = "3 settings"
    "note": {"pl": "Opis zmiany (do historii, opcjonalnie)", "en": "Change note (for the history, optional)"},
    "loosens": {"pl": "Zmiana luzuje ochronę", "en": "This change weakens protection"},
    "pw_info": {"pl": "Potem pojawi się okienko rootwhy z hasłem i poleceniem pomocnika.",
                "en": "Next comes the rootwhy dialog with your password and the helper's command."},
    "saving": {"pl": "Zapisuję…", "en": "Saving…"},
    "saved": {"pl": "Zapisano. Działa od razu we wszystkich sesjach Claude Code",
              "en": "Saved. Applies to all Claude Code sessions right away"},
    "restored": {"pl": "Przywrócono. Działa od razu we wszystkich sesjach Claude Code",
                 "en": "Restored. Applies to all Claude Code sessions right away"},
    "restore": {"pl": "Przywróć", "en": "Restore"},
    "restore_q": {"pl": "Przywrócić stan sprzed zapisu {id}?", "en": "Restore the state from before save {id}?"},
    "no_changes": {"pl": "Brak różnic względem obecnych ustawień", "en": "No difference from the current settings"},
    "not_system": {"pl": "piigate nie jest zainstalowany w trybie systemowym — uruchom instalator (zob. README)",
                   "en": "piigate is not installed in system mode — run the installer (see README)"},
    "no_askpass": {"pl": "Brak zaufanego okienka rootwhy — zapis niemożliwy (zob. README)",
                   "en": "No trusted rootwhy dialog — saving is not possible (see README)"},
    "too_many": {"pl": "Za dużo zmian na jeden zapis (najwyżej {n} operacji) — zapisz część z nich najpierw",
                 "en": "Too many changes for one save (at most {n} operations) — save some of them first"},
    "too_long": {"pl": "Zmiany są za długie na jeden zapis — zapisz część z nich najpierw",
                 "en": "The changes are too long for one save — save some of them first"},
    "failed": {"pl": "Nie zapisano.", "en": "Not saved."},
    "exit_code": {"pl": "kod wyjścia", "en": "exit code"},
    "close_q": {"pl": "Odrzucić niezapisane zmiany?", "en": "Discard unsaved changes?"},
    "close_body": {"pl": "Zamknięcie okna usunie zmiany, których nie zapisano.", "en": "Closing the window drops the changes you have not saved."},
    "keep_editing": {"pl": "Wróć", "en": "Keep editing"},
    "cancelled": {"pl": "Anulowano — nic nie zapisano", "en": "Cancelled — nothing was saved"},
    "broken": {"pl": "Nie można wczytać ustawień systemowych:", "en": "Cannot load the system settings:"},
    "add": {"pl": "Dodaj", "en": "Add"},
    "none": {"pl": "brak", "en": "none"},
    "no_history": {"pl": "Brak zapisów", "en": "No saves yet"},
        "overlay": {"pl": "Twoja nakładka", "en": "Your overlay"},
    "edit_value": {"pl": "Wartość", "en": "Value"},
    "bad_value": {"pl": "Niepoprawna wartość", "en": "Invalid value"},
    "restore_from": {"pl": "Przywrócenie z zapisu", "en": "Restored from save"},
    "pending": {"pl": "Najpierw zapisz albo odrzuć niezapisane zmiany", "en": "Save or discard your unsaved changes first"},
    "settings_of": {"pl": "Ustawienia", "en": "Settings"},
    "results": {"pl": "Wyniki", "en": "Results"},
    "read_only": {"pl": "Tylko do odczytu", "en": "Read only"},
}

_EFFECTS = {
    "adds": {"pl": "Mniej wpisów jest chronionych.", "en": "Fewer entries are protected."},
    "lower_stricter": {"pl": "Wyższy limit — przepuszcza więcej.", "en": "A higher limit lets more through."},
    "higher_stricter": {"pl": "Niższy limit — przepuszcza więcej.", "en": "A lower limit lets more through."},
    "false_stricter": {"pl": "Przepuszcza więcej niż dotąd.", "en": "Lets more through than before."},
    "true_stricter": {"pl": "Wyłącza zabezpieczenie.", "en": "Switches a protection off."},
    "root_only": {"pl": "Zmienia ustawienie zaufania — sprawdź uważnie.", "en": "Changes a trust setting — check it carefully."},
}
# the three false_stricter keys: loosening is false -> true
_KEY_EFFECTS = {
    "consent": {"pl": "Odmowa zamienia się w pytanie — możesz zezwolić na to, co było blokowane.",
                "en": "A denial becomes a question — you can allow what was blocked."},
    "sources.only_phi_projects": {"pl": "Treść sprawdzana tylko w projektach PHI — inne nie.",
                                  "en": "Content is checked only in PHI projects — not in others."},
    "sources.content_check.enabled": {"pl": "Pliki bez wykrytych danych są przepuszczane zamiast odrzucane.",
                                      "en": "Files without detected data are let through instead of denied."},
}


def plural(n: int, pl: tuple[str, str, str], en: tuple[str, str]) -> str:
    """`n` with its noun: Polish 1 / 2–4 / 5+ (12–14 are 5+ forms), English 1 / many."""
    if lang() == "pl":
        form = pl[0] if n == 1 else pl[1] if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14 else pl[2]
        return f"{n} {form}"
    return f"{n} {en[0] if n == 1 else en[1]}"


def n_settings(n: int) -> str:
    return plural(n, ("ustawienie", "ustawienia", "ustawień"), ("setting", "settings"))


def op_keys(ops: list[str]) -> int:
    """How many settings a journal entry touched (its ops are `key=…`, `key+=…`, `key-=…`)."""
    return len({re.split(r"[+-]?=", o, maxsplit=1)[0] for o in ops})


def lang() -> str:
    for var in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(var, "")
        if value:
            return "pl" if value.lower().startswith("pl") else "en"
    return "en"


def tr(key: str, **kw) -> str:
    return TEXTS[key][lang()].format(**kw)


def effect(setting: schema.Setting) -> dict:
    """One line about what a LOOSENING change of this setting means (false -> true for a false_stricter key)."""
    return _KEY_EFFECTS.get(setting.key) or _EFFECTS.get(setting.direction, _EFFECTS["root_only"])


# --- edit state ----------------------------------------------------------------------------------------------


def _same(a, b) -> bool:
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def _scalar(setting: schema.Setting, value) -> str:
    if setting.kind == "bool":
        return "true" if value else "false"
    if setting.kind in ("int", "float"):
        return json.dumps(value)
    if setting.kind in ("dict", "argv", "tool_list"):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return str(value)


class Editor:
    """Edited values of every setting (`cfg` is the effective configuration: shipped defaults + system overrides)."""

    def __init__(self, cfg: dict):
        self.rebase(cfg)

    def rebase(self, cfg: dict) -> None:
        """New baseline (after a save or a reload); edits are dropped."""
        self._orig = {s.key: copy.deepcopy(schema.get(cfg, s.key)) for s in schema.SETTINGS}
        self._now = copy.deepcopy(self._orig)

    def values(self) -> dict:
        cfg: dict = {}
        for key, value in self._now.items():
            cfg = schema.set_(cfg, key, value)
        return cfg

    def get(self, key: str):
        return copy.deepcopy(self._now[key])

    def original(self, key: str):
        return copy.deepcopy(self._orig[key])

    def set(self, key: str, value) -> None:
        if key not in self._now:
            raise KeyError(key)
        self._now[key] = copy.deepcopy(value)

    def reset(self) -> None:
        self._now = copy.deepcopy(self._orig)

    def changed(self) -> list[str]:
        return [s.key for s in schema.SETTINGS if not _same(self._orig[s.key], self._now[s.key])]

    def ops(self) -> list[admin.Op]:
        by_key = schema.by_key()
        out = []
        for key in self.changed():
            s, old, new = by_key[key], self._orig[key], self._now[key]
            if s.kind in admin.LIST_KINDS:
                old, new = list(old or []), list(new or [])
                out += [admin.Op(key, "-=", x) for x in old if x not in new]
                out += [admin.Op(key, "+=", x) for x in dict.fromkeys(new) if x not in old]
            else:
                out.append(admin.Op(key, "=", _scalar(s, new)))
        return out

    def diff(self) -> list[dict]:
        return [
            {"key": k, "old": self._orig[k], "new": self._now[k], "loosening": schema.is_loosening(k, self._orig[k], self._now[k])}
            for k in self.changed()
        ]


# --- files in /etc/piigate -----------------------------------------------------------------------------------


def read_root_bytes(path, limit: int = MAX_BYTES) -> bytes:
    """A regular file (symlinks refused), owned by root, not writable by group or others, at most `limit` bytes;
    opened non-blocking (a FIFO must not hang the window). ValueError otherwise."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as e:
        raise ValueError(f"{os.path.basename(path)}: {type(e).__name__}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{os.path.basename(path)}: not a regular file")
        if st.st_uid != config.SYSTEM_OWNER_UID or st.st_mode & 0o022:
            raise ValueError(f"{os.path.basename(path)}: must be owned by root and not writable by others")
        data = b""
        while len(data) <= limit:
            chunk = os.read(fd, limit + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError as e:
        raise ValueError(f"{os.path.basename(path)}: {type(e).__name__}") from None
    finally:
        os.close(fd)
    if len(data) > limit:
        raise ValueError(f"{os.path.basename(path)}: larger than {limit} bytes")
    return data


def read_root_json(path) -> dict:
    try:
        data = json.loads(read_root_bytes(path).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise ValueError(f"{os.path.basename(path)}: not valid JSON") from None
    if not isinstance(data, dict):
        raise ValueError(f"{os.path.basename(path)}: a JSON object expected")
    return data


def _defaults() -> dict:
    return json.loads(config.DEFAULT_CONFIG.read_text(encoding="utf-8"))


def load_state() -> dict:
    """`defaults`, the root `overrides` (config.json) and the `effective` configuration the window edits (the user's
    overlay is never part of it). ValueError when the system configuration is unreadable or invalid."""
    defaults = _defaults()
    overrides = read_root_json(config.SYSTEM_DIR / "config.json")
    if errors := schema.validate(overrides, probe=False):
        raise ValueError("; ".join(errors[:3]))
    return {"defaults": defaults, "overrides": overrides, "effective": config._merge(defaults, overrides)}


def history() -> list[dict]:
    """Configuration saves, newest first: id, time, description, ops, restored, restorable (a saved copy exists)."""
    base = config.SYSTEM_DIR / "historia"
    entries = []
    for name in ("dziennik.1.jsonl", "dziennik.jsonl"):
        try:
            raw = read_root_bytes(base / name).decode("utf-8", "replace")
        except ValueError:
            continue
        for line in raw.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if not isinstance(e, dict) or not isinstance(e.get("id"), str) or not admin.ID_RE.fullmatch(e["id"]):
                continue
            ops = e.get("ops") if isinstance(e.get("ops"), list) else []
            entries.append({
                "id": e["id"], "time": str(e.get("time", ""))[:25], "description": str(e.get("description", ""))[:300],
                "ops": [str(o) for o in ops][: admin.MAX_OPS * 4], "restored": e.get("restored") if isinstance(e.get("restored"), str) else "",
                "restorable": False,
            })  # fmt: skip
    for e in entries:
        try:
            e["restorable"] = bool(read_root_bytes(base / f"{e['id']}.json", admin.MAX_FILE))
        except ValueError:
            pass
    return entries[::-1]


def restore_plan(entry_id: str) -> dict:
    """What `piigate-admin restore <id>` will do: `expected` (the helper's own diff, from the current configuration to the
    saved copy) and `diff` (the same for the window, with the loosening mark). ValueError when it cannot be restored."""
    if not admin.ID_RE.fullmatch(entry_id):
        raise ValueError("not a history id")
    defaults = _defaults()
    current = read_root_json(config.SYSTEM_DIR / "config.json")
    saved = read_root_json(config.SYSTEM_DIR / "historia" / f"{entry_id}.json")
    if errors := schema.validate(saved, probe=False):
        raise ValueError("; ".join(errors[:3]))
    expected = admin.config_diff(current, saved, defaults)
    editor = Editor(config._merge(defaults, current))
    target = config._merge(defaults, saved)
    for s in schema.SETTINGS:
        editor.set(s.key, schema.get(target, s.key))
    return {"expected": expected, "diff": editor.diff()}


# --- the helper's command line -------------------------------------------------------------------------------


def restore_argv(entry_id: str, expected: list[str], description: str) -> list[str]:
    return consent.sudo_argv(project.ADMIN, "restore", entry_id, *expected, "--opis", description)


def too_big(n_ops: int, argv: list[str]) -> str | None:
    """A message when the helper would refuse the call (so sudo is not called): too many operations or arguments."""
    size = sum(len(a.encode("utf-8", "surrogateescape")) for a in argv[consent.SUDO_PREFIX_LEN + 1 :])
    if n_ops > admin.MAX_OPS:
        return tr("too_many", n=admin.MAX_OPS)
    if size > admin.MAX_ARGV_BYTES:
        return tr("too_long")
    return None


def description_problem(text: str) -> str | None:
    if len(text) > admin.MAX_DESCRIPTION:
        return f"--opis: longer than {admin.MAX_DESCRIPTION} characters"
    try:
        admin._printable(text, "--opis")
    except admin.AdminError as e:
        return str(e)
    return None


def ops_problem(ops: list[admin.Op]) -> str | None:
    """The helper's own syntax check of the operations (control characters, look-alike letters …)."""
    try:
        admin.parse_ops(admin.format_ops(ops))
    except admin.AdminError as e:
        return str(e)
    return None



def short_time(iso: str) -> str:
    """2026-12-12T10:14:00+0100 -> 2026-12-12 10:14"""
    return iso[:16].replace("T", " ")


def _fmt(value) -> str:
    if isinstance(value, bool):
        return "on" if value else "off"
    if value is None:
        return "null"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return str(value)


def diff_lines(d: dict) -> list[str]:
    """The lines of one `Editor.diff()` item: `- old` / `+ new`; for a list one line per item that goes or comes."""
    s = schema.by_key()[d["key"]]
    if s.kind in admin.LIST_KINDS:
        old, new = list(d["old"] or []), list(d["new"] or [])
        return [f"− {x}" for x in old if x not in new] + [f"+ {x}" for x in new if x not in old]
    return [f"− {_fmt(d['old'])}", f"+ {_fmt(d['new'])}"]


def matches(s: schema.Setting, query: str) -> bool:
    q = query.casefold().strip()
    return bool(q) and any(q in text.casefold() for text in (s.key, *s.title.values(), *s.help.values()))


def run_guarded(call):
    """The worker body: `call()` returns the privileged run's outcome; any exception becomes an "unavailable" outcome, so
    the window never stays busy."""
    try:
        return call()
    except Exception as e:  # noqa: BLE001 — whatever happens, the window must hear back
        return consent.Outcome("unavailable", f"{type(e).__name__}: {str(e)[:200]}")
