"""Settings schema: the single source of truth about every piigate setting (stdlib only — hooks import it).

Each `Setting` declares the key (dotted, as in `config.json`), the value kind, the panel group, the texts (Polish and
English) and the direction: how a change may move protection. The settings window, the root helper and the
configuration overlay all read this table; `tests/test_schema.py` keeps it in step with `config.json`.

Also home of the pattern checks shared with `project.py` (`safe_pattern`, `probe`): an expensive regex must not reach
the gate.
"""

import copy
import json
import math
import re
import subprocess
import sys
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

PROBE_TIMEOUT_S = 2
MAX_BOUND, MAX_PRODUCT, MAX_CHARS = 64, 1000, 64

# --- pattern checks (moved from project.py, unchanged) -----------------------------------------------------


def _parser_module():
    try:
        from re import _constants as C
        from re import _parser as P
    except ImportError:
        return None, None
    return C, P


def _repeats(C) -> set:
    return {C.MAX_REPEAT, C.MIN_REPEAT} | ({C.POSSESSIVE_REPEAT} if hasattr(C, "POSSESSIVE_REPEAT") else set())


def _children(op, av, C) -> list | None:
    """Sub-sequences of a tree node; [] — a leaf; None — an opcode outside the allow-list (rejected, safe default)."""
    if op in (C.LITERAL, C.NOT_LITERAL, C.IN, C.ANY, C.AT, C.CATEGORY):
        return []
    if op in _repeats(C):
        return [av[2]]
    if op == C.SUBPATTERN:
        return [av[-1]]
    if op == C.BRANCH:
        return list(av[1])
    if op in (C.ASSERT, C.ASSERT_NOT):
        return [av[1]]
    if op == getattr(C, "ATOMIC_GROUP", object()):
        return [av]
    return None


def safe_pattern(pattern: str) -> str | None:
    """Static analysis of the expression tree (re._parser): None or the reason for rejection. Project identifiers have
    a fixed or nearly fixed length, so the number of ways to match from one position must be small:
    - only known tree opcodes (literals, classes, anchors, groups, alternation, repeats, lookahead, atomic groups);
    - every quantifier has an upper bound ≤ MAX_BOUND (`+`, `*`, `{n,}` — rejected);
    - the body of a repeat with a bound > 1 has a fixed width (no `{m,n}` with m≠n and no alternation inside — `(a+)+`,
      `(a|aa){1,64}`, `(?:a{1,10}){1,10}` rejected);
    - ambiguity (product of `max−min+1` in a sequence, sum over alternation branches) ≤ MAX_PRODUCT —
      `\\d{1,64}\\d{1,64}x` rejected, `\\b\\d{3}(?:-\\d{3}){2}\\b` and `(?:AB|CD)-\\d{6}` pass;
    - the pattern's character set (for probe texts) ≤ MAX_CHARS."""
    C, P = _parser_module()
    if C is None:
        return "cannot analyse the pattern with this Python version"

    class Rejected(Exception):
        pass

    def ambiguity(elements) -> int:
        """Number of ways to match the sequence from one position (upper bound); Rejected on a bad structure."""
        result = 1
        for op, av in elements:
            if op in (C.GROUPREF, C.GROUPREF_EXISTS):
                raise Rejected("backreference (\\1)")
            children = _children(op, av, C)
            if children is None:
                raise Rejected(f"construct {op} is not on the allow-list")
            if op in (C.ASSERT, C.ASSERT_NOT) and av[0] < 0:
                raise Rejected("lookbehind (?<=…)/(?<!…)")
            if op in _repeats(C):
                mn, mx, content = av
                if mx == C.MAXREPEAT or mx > MAX_BOUND:
                    raise Rejected(
                        f"quantifier without an upper bound or above {MAX_BOUND} (+, *, {{n,}}) — use {{1,{MAX_BOUND}}}"
                    )
                inner = ambiguity(content)
                if mx > 1 and (inner > 1 or _has_alternation(content, C)):
                    raise Rejected("repeat of a variable-width body ((a+)+, (a|aa){1,64}, (a{1,9}){1,9})")
                result *= (mx - mn + 1) * inner
            elif op == C.BRANCH:
                result *= sum(ambiguity(g) for g in children)
            else:
                for d in children:
                    result *= ambiguity(d)
            if result > MAX_PRODUCT:
                raise Rejected(f"too many ways to match (over {MAX_PRODUCT}) — narrow the quantifiers")
        return result

    try:
        ambiguity(P.parse(pattern))
        all_chars, _ = _pattern_chars(pattern)
    except Rejected as e:
        return str(e)
    except Exception as e:  # noqa: BLE001 — analysis error = rejection (deny by default)
        return f"cannot analyse the pattern ({type(e).__name__})"
    if len(all_chars) > MAX_CHARS:
        return f"over {MAX_CHARS} distinct characters in the pattern — narrow the character classes"
    return None


def _has_alternation(elements, C) -> bool:
    for op, av in elements:
        if op == C.BRANCH:
            return True
        if any(_has_alternation(d, C) for d in _children(op, av, C) or []):
            return True
    return False


def _pattern_chars(pattern: str) -> tuple[list[str], list[list[str]]]:
    """Characters the pattern matches (literals, range ends, representatives of categories and negations) — for the
    whole pattern and separately for the body of every repeat (probe texts are built per repeat)."""
    C, P = _parser_module()
    categories = {"CATEGORY_DIGIT": "1", "CATEGORY_WORD": "a", "CATEGORY_SPACE": " "}
    complement_chars = {"a", "1", " ", "!", "-"}  # representatives of complements ([^x], \D, \W, .)
    bodies: list[list[str]] = []

    def collect(elements) -> set[str]:
        chars: set[str] = set()
        for op, av in elements:
            if op == C.LITERAL:
                chars.add(chr(av))
            elif op == C.NOT_LITERAL:
                chars |= {chr(av)} | complement_chars
            elif op == C.IN:
                for op2, av2 in av:
                    if op2 == C.LITERAL:
                        chars.add(chr(av2))
                    elif op2 == C.RANGE:
                        chars.update({chr(av2[0]), chr(av2[1]), chr((av2[0] + av2[1]) // 2)})
                    elif op2 == C.CATEGORY:
                        chars |= {categories.get(str(av2), "a")} | (complement_chars if "NOT" in str(av2) else set())
                    elif op2 == C.NEGATE:
                        chars |= complement_chars
            elif op in (C.ANY, C.CATEGORY):
                chars |= complement_chars
            for d in _children(op, av, C) or []:
                inner = collect(d)
                if op in _repeats(C):
                    bodies.append(sorted(inner))
                chars |= inner
        return chars

    all_chars = set(collect(P.parse(pattern))) if C is not None else set()
    all_chars |= {ch for ch in pattern if ch.isalnum() or ch in "-_/.:@ "}
    return sorted(all_chars), bodies


PROBE_SCRIPT = r"""
import re, sys, json
data = json.loads(sys.stdin.read())
general = [c * 3000 + "!" for c in ("a", "A", "1", " ", "-", "aA1 ", "AB-", "_")]
for pattern, groups in data:
    r = re.compile(pattern)
    texts = list(general)
    for chars in groups:
        texts += [ch * 3000 + "!" for ch in chars]
        texts += ["".join(chars) * (3000 // max(1, len(chars))) + "!", "".join(reversed(chars)) * (3000 // max(1, len(chars)))]
    for t in texts:
        for _ in r.finditer(t):
            pass
"""


def probe(patterns: list[str]) -> str | None:
    """Runs the patterns on adversarial texts (built from the characters of the whole pattern and of every repeat body)
    in a separate process with a time limit (re cannot be interrupted). The last line of defence is in
    hooks/run.sh: a filter timeout = output hidden."""
    data = []
    for w in patterns:
        all_chars, bodies = _pattern_chars(w)
        data.append((w, [all_chars, *bodies[:20]]))
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-c", PROBE_SCRIPT],
            input=json.dumps(data),
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT_S,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"pattern too expensive (probe over {PROBE_TIMEOUT_S} s — backtracking)"
    except OSError as e:
        return f"cannot check the patterns ({type(e).__name__})"
    return None if result.returncode == 0 else "pattern probe failed"


# --- the settings table ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Setting:
    key: str  # dotted, as in config.json
    kind: str  # bool int float str path path_list str_list regex_list choice argv url dict tool_list
    group: str
    title: dict[str, str]  # {"pl": ..., "en": ...}
    help: dict[str, str]
    direction: str  # adds lower_stricter higher_stricter false_stricter true_stricter root_only
    choices: tuple[str, ...] = ()
    min: float | None = None
    max: float | None = None


GROUPS: tuple[tuple[str, dict[str, str]], ...] = (
    ("sources", {"pl": "Źródła danych", "en": "Data sources"}),
    ("gate", {"pl": "Bramka", "en": "Gate"}),
    ("text", {"pl": "Filtr tekstu", "en": "Text filter"}),
    ("engine", {"pl": "Silnik", "en": "Engine"}),
    ("ollama", {"pl": "Ollama", "en": "Ollama"}),
    ("analysis", {"pl": "Analiza", "en": "Analysis"}),
    ("anonymization", {"pl": "Anonimizacja", "en": "Anonymization"}),
    ("sensors", {"pl": "Czujniki", "en": "Sensors"}),
    ("mail", {"pl": "Poczta", "en": "Mail"}),
    ("projects", {"pl": "Projekty", "en": "Projects"}),
)


def _s(key, kind, group, direction, pl, en, **limits) -> Setting:
    """pl / en: (title, help) pairs."""
    return Setting(
        key, kind, group, {"pl": pl[0], "en": en[0]}, {"pl": pl[1], "en": en[1]}, direction,
        tuple(limits.pop("choices", ())), **limits,
    )  # fmt: skip


SETTINGS: tuple[Setting, ...] = (
    # --- sources
    _s("sources.directories", "path_list", "sources", "adds",
       ("Katalogi wrażliwe", "Katalogi z danymi wrażliwymi: każdy plik w środku jest filtrowany."),
       ("Sensitive directories", "Directories with sensitive data: every file inside is filtered.")),
    _s("sources.extensions", "str_list", "sources", "adds",
       ("Rozszerzenia plików", "Rozszerzenia, których zawartość sprawdza bramka (np. .csv, .pdf)."),
       ("File extensions", "Extensions whose content the gate checks (e.g. .csv, .pdf).")),
    _s("sources.exempt_directories", "path_list", "sources", "root_only",
       ("Katalogi wyłączone", "Katalogi, w których rozszerzenie nie uruchamia sprawdzania (fałszywe alarmy)."),
       ("Exempt directories", "Directories where an extension does not trigger a check (false positives).")),
    _s("sources.only_phi_projects", "bool", "sources", "false_stricter",
       ("Tylko projekty PHI", "Włączone: zawartość sprawdzana tylko w projektach PHI i poza repozytoriami git."),
       ("Only PHI projects", "On: content is checked only in PHI projects and outside git repositories.")),
    _s("sources.non_public", "path_list", "sources", "adds",
       ("Lokalizacje niepubliczne", "Katalogi pobrań i tymczasowe, traktowane jako niepubliczne."),
       ("Non-public locations", "Download and temporary directories treated as non-public.")),
    _s("sources.public_repo_min_age_h", "int", "sources", "higher_stricter",
       ("Wiek repozytorium bez sprawdzania (h)", "Pliki z danymi (.sql, .csv…) w repozytorium git bez znacznika PHI nie są sprawdzane, gdy repozytorium istnieje co najmniej tyle godzin. Nowe repozytorium (np. git init obok zrzutu bazy) nie zwalnia ze sprawdzania."),
       ("Repository age before skipping checks (h)", "Data files (.sql, .csv…) in a git repository without a PHI marker are not checked once the repository is at least this many hours old. A new repository (e.g. git init next to a database dump) does not lift the check."),
       min=0, max=8760),
    _s("sources.system_directories", "path_list", "sources", "root_only",
       ("Katalogi systemowe", "Katalogi systemu, których pliki bramka uznaje za zaufane."),
       ("System directories", "System directories whose files the gate treats as trusted.")),
    _s("sources.content_check.enabled", "bool", "sources", "false_stricter",
       ("Sprawdzanie zawartości", "Włączone: bramka sprawdza zawartość i przepuszcza pliki bez danych; wyłączone: każdy taki plik jest odrzucany."),
       ("Content check", "On: the gate checks contents and lets clean files through; off: every such file is denied.")),
    _s("sources.content_check.limit_mb", "int", "sources", "lower_stricter",
       ("Limit rozmiaru pliku (MB)", "Największy plik sprawdzany co do zawartości; większe są odrzucane, więc wyższy limit przepuszcza więcej."),
       ("File size limit (MB)", "The largest file whose content is checked; larger files are denied, so a higher limit lets more through."), min=1, max=1024),
    _s("sources.content_check.max_files", "int", "sources", "lower_stricter",
       ("Maks. liczba plików", "Ile plików bramka sprawdza w jednym poleceniu; przy większej liczbie polecenie jest odrzucane, więc wyższy limit przepuszcza więcej."),
       ("Maximum files", "How many files the gate checks in one command; more matches are denied, so a higher limit lets more through."), min=1, max=10000),
    _s("sources.commands", "regex_list", "sources", "adds",
       ("Polecenia z danymi produkcyjnymi", "Wyrażenia regularne poleceń Bash, które zwracają dane produkcyjne."),
       ("Production-data commands", "Regexes of Bash commands that return production data.")),
    _s("sources.commands_without_output", "str_list", "sources", "root_only",
       ("Polecenia bez wyniku", "Polecenia, które nie wypisują treści plików (np. cp, mv) i nie są sprawdzane."),
       ("Commands without output", "Commands that print no file content (e.g. cp, mv) and are not checked.")),
    # --- gate
    _s("protected", "path_list", "gate", "adds",
       ("Katalogi chronione", "Katalogi samego filtra, których agent nie może czytać ani zmieniać."),
       ("Protected directories", "The filter's own directories the agent may neither read nor change.")),
    _s("consent", "bool", "gate", "false_stricter",
       ("Pytanie o zgodę", "Włączone: zwykła odmowa zamienia się w pytanie do człowieka."),
       ("Ask for consent", "On: an ordinary denial becomes a question to the human.")),
    _s("shell_shadow", "bool", "gate", "root_only",
       ("Tryb cienia powłoki", "Drugi, równoległy osąd poleceń Bash — tylko liczniki, bez wpływu na decyzje."),
       ("Shell shadow mode", "A second, parallel judgement of Bash commands — counters only, no effect on decisions.")),
    _s("unfiltered_tools", "tool_list", "gate", "root_only",
       ("Narzędzia bez filtra", "Narzędzia, których wynik omija filtr (np. lokalny podagent LLM)."),
       ("Unfiltered tools", "Tools whose output bypasses the filter (e.g. a local LLM subagent).")),
    _s("tables.sample_rows", "int", "gate", "lower_stricter",
       ("Wiersze próbki tabeli", "Ile przykładowych wierszy tabeli widzi model (0 = żadnych)."),
       ("Table sample rows", "How many sample rows of a table the model sees (0 = none)."), min=0, max=100),
    _s("tables.plain_columns", "str_list", "gate", "root_only",
       ("Kolumny jawne", "Kolumny bez danych osobowych, których wartości nie są maskowane."),
       ("Plain columns", "Columns without personal data whose values are not masked.")),
    # --- text
    _s("text.auto_english", "bool", "text", "true_stricter",
       ("Automatyczny angielski", "Teksty rozpoznane jako angielskie są sprawdzane także modelem angielskim."),
       ("Automatic English", "Text detected as English is also checked with the English model.")),
    _s("text.dates", "choice", "text", "root_only",
       ("Daty", "Które daty są maskowane: wszystkie, tylko urodzenia albo żadne."),
       ("Dates", "Which dates are masked: all, birth dates only, or none."), choices=("all", "birth", "none")),
    _s("text.drugs", "bool", "text", "true_stricter",
       ("Leki", "Maskowanie nazw leków z dawką."),
       ("Drugs", "Masking of drug names with a dose.")),
    _s("text.organizations", "bool", "text", "true_stricter",
       ("Organizacje", "Maskowanie nazw organizacji."),
       ("Organizations", "Masking of organization names.")),
    _s("text.plain_words", "str_list", "text", "root_only",
       ("Słowa jawne", "Słowa, które silnik błędnie bierze za dane osobowe i które nie są maskowane."),
       ("Plain words", "Words the engine wrongly takes for personal data; they are not masked.")),
    _s("text.labels", "dict", "text", "root_only",
       ("Etykiety", "Nazwy etykiet w pseudonimach (typ danych → etykieta)."),
       ("Labels", "Label names used in pseudonyms (data type → label).")),
    # --- engine
    _s("engine.mode", "choice", "engine", "root_only",
       ("Tryb silnika", "local: w pamięci serwera MCP; container: kontener Presidio pod adresem z ustawień."),
       ("Engine mode", "local: in the MCP server's memory; container: a Presidio container at the configured address."),
       choices=("local", "container")),
    _s("engine.languages", "str_list", "engine", "root_only",
       ("Języki", "Języki, w których silnik szuka danych osobowych."),
       ("Languages", "Languages in which the engine looks for personal data.")),
    _s("engine.container_url", "url", "engine", "root_only",
       ("Adres kontenera", "Adres API kontenera Presidio (tylko pętla zwrotna)."),
       ("Container address", "Address of the Presidio container API (loopback only).")),
    _s("engine.threshold", "float", "engine", "lower_stricter",
       ("Próg pewności", "Minimalna pewność trafienia; niższy próg maskuje więcej."),
       ("Confidence threshold", "Minimum confidence of a hit; a lower threshold masks more."), min=0, max=1),
    _s("engine.timeout_s", "int", "engine", "root_only",
       ("Limit czasu silnika (s)", "Po ilu sekundach żądanie do silnika uznaje się za nieudane."),
       ("Engine timeout (s)", "After how many seconds a request to the engine counts as failed."), min=1, max=3600),
    # --- ollama
    _s("ollama.enabled", "bool", "ollama", "true_stricter",
       ("Drugi przebieg Ollamy", "Lokalny model sprawdza tekst po silniku NER."),
       ("Ollama second pass", "A local model checks the text after the NER engine.")),
    _s("ollama.url", "url", "ollama", "root_only",
       ("Adres Ollamy", "Adres serwera Ollama (tylko pętla zwrotna)."),
       ("Ollama address", "Address of the Ollama server (loopback only).")),
    _s("ollama.model", "str", "ollama", "root_only",
       ("Model Ollamy", "Nazwa lokalnego modelu używanego w drugim przebiegu."),
       ("Ollama model", "Name of the local model used for the second pass.")),
    _s("ollama.sources", "str_list", "ollama", "adds",
       ("Źródła dla Ollamy", "Rodzaje źródeł (mail, files), w których działa drugi przebieg."),
       ("Ollama sources", "Kinds of sources (mail, files) where the second pass runs.")),
    _s("ollama.timeout_s", "int", "ollama", "root_only",
       ("Limit czasu Ollamy (s)", "Po ilu sekundach odpowiedź modelu uznaje się za nieudaną."),
       ("Ollama timeout (s)", "After how many seconds the model's answer counts as failed."), min=1, max=3600),
    # --- analysis
    _s("analysis.agent_command", "argv", "analysis", "root_only",
       ("Polecenie agenta analizy", "Lokalne polecenie (argv) uruchamiane przez piigate_analyze; puste = brak."),
       ("Analysis agent command", "Local command (argv) run by piigate_analyze; empty = none.")),
    _s("analysis.timeout_s", "int", "analysis", "root_only",
       ("Limit czasu analizy (s)", "Po ilu sekundach agent analizy zostaje przerwany."),
       ("Analysis timeout (s)", "After how many seconds the analysis agent is stopped."), min=1, max=86400),
    # --- anonymization
    _s("anonymization.directory", "path", "anonymization", "root_only",
       ("Katalog kopii", "Gdzie trafiają zanonimizowane kopie plików."),
       ("Copies directory", "Where anonymized copies of files are written.")),
    _s("anonymization.mail_mcp", "argv", "anonymization", "root_only",
       ("Serwer poczty dla mail_query", "Polecenie serwera MCP poczty (argv albo lista poleceń); puste = brak."),
       ("Mail server for mail_query", "Command of the mail MCP server (argv or a list of argvs); empty = none.")),
    _s("anonymization.model_rows", "int", "anonymization", "root_only",
       ("Wiersze dla modelu", "Ile wierszy tabeli trafia do modelu przy anonimizacji."),
       ("Rows for the model", "How many table rows go to the model during anonymization."), min=1, max=1000000),
    _s("anonymization.model_chars", "int", "anonymization", "root_only",
       ("Znaki dla modelu", "Ile znaków tekstu trafia do modelu przy anonimizacji."),
       ("Characters for the model", "How many characters of text go to the model during anonymization."),
       min=1, max=100000000),
    # --- sensors
    _s("sensors.pesel", "bool", "sensors", "true_stricter",
       ("Czujnik PESEL", "Maskowanie numerów PESEL w każdym wyniku."),
       ("PESEL sensor", "Masking of PESEL numbers in every result.")),
    _s("sensors.account", "bool", "sensors", "true_stricter",
       ("Czujnik konta", "Maskowanie numerów kont bankowych w każdym wyniku."),
       ("Account sensor", "Masking of bank account numbers in every result.")),
    _s("sensors.card", "bool", "sensors", "true_stricter",
       ("Czujnik karty", "Maskowanie numerów kart płatniczych w każdym wyniku."),
       ("Card sensor", "Masking of payment card numbers in every result.")),
    # --- mail
    _s("mail_mcp", "regex_list", "mail", "adds",
       ("Serwery poczty MCP", "Wyrażenia nazw narzędzi MCP poczty, których wynik jest pseudonimizowany."),
       ("Mail MCP tools", "Regexes of mail MCP tool names whose output is pseudonymized.")),
    # --- projects
    _s("paths.documents", "path", "projects", "root_only",
       ("Katalog Dokumenty", "Katalog użyty za {documents} w trybie systemowym; puste = ~/Documents."),
       ("Documents folder", "Documents folder used for {documents} in system mode; empty = ~/Documents.")),
    _s("project_directories.sensitive", "str", "projects", "root_only",
       ("Katalog wrażliwy w projekcie", "Nazwa podkatalogu projektu z danymi wrażliwymi."),
       ("Sensitive directory in a project", "Name of the project subdirectory holding sensitive data.")),
    _s("project_directories.anonymized", "str", "projects", "root_only",
       ("Katalog kopii w projekcie", "Nazwa podkatalogu projektu z zanonimizowanymi kopiami."),
       ("Copies directory in a project", "Name of the project subdirectory holding anonymized copies.")),
)  # fmt: skip

_BY_KEY: dict[str, Setting] = {s.key: s for s in SETTINGS}


def by_key() -> dict[str, Setting]:
    return dict(_BY_KEY)


# --- access ------------------------------------------------------------------------------------------------


def get(cfg: dict, key: str) -> Any:
    """Value at a dotted key; None when absent."""
    node: Any = cfg
    for part in key.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return node


def set_(cfg: dict, key: str, value) -> dict:
    """A copy of `cfg` with `key` set (intermediate dicts created)."""
    result = copy.deepcopy(cfg)
    node = result
    *parents, last = key.split(".")
    for part in parents:
        if not isinstance(node.get(part), dict):
            node[part] = {}
        node = node[part]
    node[last] = copy.deepcopy(value)
    return result


# --- validation --------------------------------------------------------------------------------------------

MAX_ITEMS, MAX_STRING = 500, 1000
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def _is_path(v) -> bool:
    return isinstance(v, str) and 0 < len(v) <= MAX_STRING and "\0" not in v and v.startswith(("/", "~", "{documents}"))


def _is_argv(v) -> bool:
    return isinstance(v, list) and bool(v) and all(isinstance(a, str) and a and "\0" not in a for a in v)


TOOL_FIELDS = frozenset({"name", "commands", "mcp_tools", "dir_option", "dir_param", "deny_options"})


def _check_tool(e, run_probe: bool) -> str | None:
    """One `unfiltered_tools` entry (see gate.unfiltered_tools): the reason it is invalid, else None."""
    if not isinstance(e, dict):
        return "every entry must be an object"
    if unknown := sorted(set(e) - TOOL_FIELDS):
        return f"unknown field {unknown[0]!r} (allowed: {', '.join(sorted(TOOL_FIELDS))})"
    commands = e.get("commands", [])  # optional, as in gate.unfiltered_tools: an MCP-only entry has none
    if not isinstance(commands, list) or len(commands) > MAX_ITEMS or not all(
        isinstance(c, str) and c and len(c) <= MAX_STRING and "\0" not in c for c in commands
    ):
        return "`commands`: a list of non-empty strings expected"
    for field in ("name", "dir_option", "dir_param"):
        if field in e and (not isinstance(e[field], str) or not e[field] or len(e[field]) > MAX_STRING or "\0" in e[field]):
            return f"`{field}`: a non-empty string expected"
    if "mcp_tools" in e:
        pattern = e["mcp_tools"]
        if not isinstance(pattern, str) or len(pattern) > MAX_STRING or "\0" in pattern:
            return "`mcp_tools`: a regular expression (string) expected"
        try:
            re.compile(pattern)
        except re.error as err:
            return f"`mcp_tools`: invalid regular expression ({err.msg})"
        if pattern and run_probe and (reason := probe([pattern])):
            return f"`mcp_tools`: {reason}"
    deny = e.get("deny_options", {})
    if not isinstance(deny, dict) or not all(
        isinstance(o, str) and o and isinstance(vals, list) and all(isinstance(x, str) for x in vals)
        for o, vals in deny.items()
    ):
        return "`deny_options`: an object of option → list of strings expected"
    return None


def _check(s: Setting, v, run_probe: bool = True) -> str | None:
    """None when `v` is a valid value of the setting, else the reason. `run_probe=False`: regexes are compiled but not
    run on adversarial texts (the root-owned configuration: no subprocess on every hook call)."""
    kind = s.kind
    if kind == "bool":
        return None if isinstance(v, bool) else "true or false expected"
    if kind in ("int", "float"):
        ok = isinstance(v, int) if kind == "int" else isinstance(v, (int, float))
        if not ok or isinstance(v, bool) or not math.isfinite(v):
            return f"a finite {'whole ' if kind == 'int' else ''}number expected"
        if (s.min is not None and v < s.min) or (s.max is not None and v > s.max):
            return f"outside the range {s.min}–{s.max}"
        return None
    if kind == "str":
        if not isinstance(v, str) or not v or len(v) > MAX_STRING or "\0" in v:
            return "a non-empty string expected"
        if s.key.startswith("project_directories.") and (re.search(r"[/\\]", v) or v in (".", "..")):
            return "a single directory name expected (no slash, not . or ..)"
        return None
    if kind == "path":
        if s.key == "paths.documents":
            if v == "":
                return None  # empty = ~/Documents
            ok = isinstance(v, str) and len(v) <= MAX_STRING and "\0" not in v and (v.startswith("/") or v == "~" or v.startswith("~/"))
            return None if ok else "empty, an absolute path or ~/… expected"
        return None if _is_path(v) else "an absolute path (or ~/…, {documents}/…) expected"
    if kind == "choice":
        return None if v in s.choices else f"one of: {', '.join(s.choices)}"
    if kind == "url":
        try:
            parts = urlsplit(v) if isinstance(v, str) else None
            host, _ = (parts.hostname, parts.port) if parts else (None, None)
        except ValueError:
            return "a valid URL expected"
        if not parts or parts.scheme not in ("http", "https") or host not in LOOPBACK_HOSTS:
            return "an http(s) URL on the loopback interface (127.0.0.1, ::1, localhost) expected"
        return None
    if kind == "dict":
        ok = isinstance(v, dict) and all(isinstance(k, str) and isinstance(x, str) for k, x in v.items())
        return None if ok else "an object of strings expected"
    if kind == "argv":
        if v is None or _is_argv(v) or (isinstance(v, list) and v and all(_is_argv(a) for a in v)):
            return None
        return "null, an argv list of strings, or a list of such lists expected"
    # list kinds
    if not isinstance(v, list) or len(v) > MAX_ITEMS:
        return f"a list of up to {MAX_ITEMS} items expected"
    if kind == "tool_list":
        for item in v:
            if reason := _check_tool(item, run_probe):
                return reason
        return None
    for item in v:
        if kind == "path_list" and not _is_path(item):
            return f"{item!r}: an absolute path (or ~/…, {{documents}}/…) expected"
        if kind in ("str_list", "regex_list") and (
            not isinstance(item, str) or not item or len(item) > MAX_STRING or "\0" in item
        ):
            return "a list of non-empty strings expected"
        if kind == "regex_list":
            try:
                re.compile(item)
            except re.error as e:
                return f"{item!r}: invalid regular expression ({e.msg})"
    if kind == "regex_list" and v and run_probe and (reason := probe(v)):
        return reason
    return None


_GROUPS = frozenset(s.key.rsplit(".", n)[0] for s in SETTINGS for n in range(1, s.key.count(".") + 1))


def _flatten(node: dict, prefix: str = "") -> list[tuple[str, Any]]:
    """(dotted key, value) pairs. An object is walked only where no setting has that name: a setting's value is always a
    leaf (`{"consent": {}}` is an invalid value, not an empty subtree), and so is an empty object outside every group
    (an unknown key)."""
    found = []
    for k, v in node.items():
        if k.startswith("_"):
            continue
        key = f"{prefix}{k}"
        if isinstance(v, dict) and key not in _BY_KEY and (v or key in _GROUPS):
            found += _flatten(v, key + ".")
        else:
            found.append((key, v))
    return found


def validate(cfg: dict, *, probe: bool = True) -> list[str]:
    """List of errors (empty = valid). Unknown keys are errors; `_*` keys (comments) are skipped. `probe=False` skips
    the subprocess probe of regex lists (for the root-owned configuration; the regexes are still compiled)."""
    if not isinstance(cfg, dict):
        return ["a JSON object expected"]
    errors = []
    for key, value in _flatten(cfg):
        s = _BY_KEY.get(key)
        if s is None:
            errors.append(f"{key}: unknown setting")
        elif reason := _check(s, value, probe):
            errors.append(f"{key}: {reason}")
    return errors


# --- direction -----------------------------------------------------------------------------------------------


def _finite(x) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def is_loosening(key: str, old, new) -> bool:
    """Does changing `key` from `old` to `new` weaken protection? Fail-closed: unknown keys, `root_only` keys (any
    change), non-finite or mismatched values all count as loosening."""
    s = _BY_KEY.get(key)
    if s is None:
        return True
    if s.direction == "root_only":
        return old != new
    if s.direction == "adds":
        if not isinstance(old, list) or not isinstance(new, list):
            return True
        return not set(map(json.dumps, old)) <= set(map(json.dumps, new))
    if s.direction in ("lower_stricter", "higher_stricter"):
        if not (_finite(old) and _finite(new)):
            return True
        return not (new <= old) if s.direction == "lower_stricter" else not (new >= old)
    if s.direction in ("false_stricter", "true_stricter"):
        if not isinstance(old, bool) or not isinstance(new, bool):
            return True
        return old is (s.direction == "true_stricter") and new is not old
    return True
