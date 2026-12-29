"""piigate hooks: `gate` (PreToolUse) and `filter` (PostToolUse). Input: the hook JSON on stdin.

Deny by default: any exception → the gate denies, the filter replaces the output with an error message.
(A crash of the PostToolUse hook itself — even with onFailure: "block" — would show the model the original, so
errors are caught here, and hooks/run.sh guards the Python start-up and the time limit.)
"""

import html
import json
import re
import sys
import time
import unicodedata
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ERROR_MESSAGE = (
    "[piigate] Output hidden — the filter could not process it safely (deny by default): {error}\n"
    "The original was NOT shown. Diagnosis: `piigate status`. Do not try to read the source bypassing the filter."
)


def _log(entry: dict) -> None:
    """Decision log without content (tool, decision, counters) — for diagnosis."""
    try:
        from piigate import config

        folder = config.data_dir()
        folder.mkdir(parents=True, exist_ok=True)
        entry = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), **entry}
        with open(folder / "decisions.log", "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:  # noqa: BLE001, S110 — the log must never stop the filter
        pass


def describe_error(e: Exception) -> str:
    """Message text only for the filter's own errors; other exceptions (ValueError: … 'Kowalski') may quote data — type only."""
    from piigate import FilterError

    if isinstance(e, FilterError):
        return str(e)
    return f"{type(e).__name__} (details hidden — they may contain data; log: piigate status)"


def _deny(reason: str) -> dict:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }


def _replacement(result) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": result}}


def error_result(tool: str, response, message: str):
    """A message shaped like the tool's own output (Claude Code ignores any other shape and shows the original)."""
    if tool == "Bash":
        return {"stdout": message, "stderr": "", "interrupted": False, "isImage": False, "noOutputExpected": False}
    if tool == "Read":
        file = (response or {}).get("file", {}) if isinstance(response, dict) else {}
        return {
            "type": "text",
            "file": {
                "filePath": file.get("filePath", ""),
                "content": message + "\n",
                "numLines": 1,
                "startLine": 1,
                "totalLines": 1,
            },
        }
    if tool == "Grep" and isinstance(response, dict):
        w = dict(response)
        w.update({"content": message, "filenames": [], "numFiles": 0, "numLines": 1, "totalLines": 1})
        return w
    return [{"type": "text", "text": message}]


# Tools of piigate's own MCP server (`mcp__plugin_piigate_piigate__…` from the plugin, `mcp__piigate__…` registered by hand)
# are never "mail tools", whatever `mail_mcp` matches (a pattern such as `mail` would catch piigate_mail_get): they filter
# their own output, and the gate must not rewrite their input. Judged by the server part of the name, not by `piigate_*`.
OWN_SERVER_RE = re.compile(r"^mcp__(?:plugin_piigate_piigate|piigate)__")


def is_mail_tool(tool: str, cfg: dict) -> bool:
    return tool.startswith("mcp__") and not OWN_SERVER_RE.match(tool) and any(re.search(w, tool) for w in cfg.get("mail_mcp", []))


def gate(data: dict) -> dict | None:
    from piigate import gate as gate_mod
    from piigate import config

    tool = data.get("tool_name", "")
    cfg = config.load(data.get("cwd") or None)
    if is_mail_tool(tool, cfg):
        return mail_input(data.get("tool_input") or {}, tool=tool, permission_mode=data.get("permission_mode"))
    if tool.startswith("mcp__") and not gate_mod.unfiltered_entry(gate_mod.unfiltered_tools(cfg), tool):
        return None  # the hook matches every MCP tool; only those in `unfiltered_tools` are checked
    tool_input = data.get("tool_input") or {}
    reason = gate_mod.Gate(cfg, data.get("cwd", "")).decision(tool, tool_input)
    if tool == "Bash":
        _shadow(cfg, data, reason)
    inner = _wrapped_inner(tool_input.get("command")) if tool == "Bash" else None
    if inner is not None and not _is_hard(reason):
        # the consent wrapper (`consent.wrap`): what counts is the gate's decision on the inner command alone — the
        # wrapper only feeds it to bash as quoted text; a hard denial of the whole line stays hard (above)
        reason = gate_mod.Gate(cfg, data.get("cwd", "")).decision("Bash", {**tool_input, "command": inner})
    if reason:
        return _consent_or_deny(cfg, data, tool, reason)
    return None


def _is_hard(reason) -> bool:
    """A denial that is never offered for consent (no denial at all is not hard)."""
    if not reason:
        return False
    from piigate import consent

    return consent.is_hard(reason)


ASK_NOTE = (
    " [piigate] If you allow this, only what comes back to Claude is filtered into pseudonyms; whatever the command "
    "sends elsewhere (network, other files) is not."
)
OPAQUE_WARNING = (
    "WARNING: piigate cannot tell what this code reads — it may reach the pseudonym map or other protected files; "
    "allow only if you understand the whole command. "
)
OPAQUE_SHORT = "WARNING: piigate cannot tell what this code reads (maybe the pseudonym map); allow only if you understand it all. "
DIALOG_NOTE = "Only what returns to Claude is filtered; what the command sends elsewhere is not. The command is shown below."
SNIPPET_MAX = 150
NOT_PLAIN = (
    "Consent: the command cannot be shown plainly in the consent window (too long, too many lines, long blank runs or "
    "unusual characters) — split or simplify it."
)
SHOWN_MAX = 800
SHOWN_LINES = 15
SHOWN_LINE = 200
SHOWN_RUN = 8


def _plain(text: str, limit: int) -> str:
    """Text for a human prompt: whitespace runs become one space, NUL and other control characters are dropped."""
    text = "".join(" " if c.isspace() else c for c in text if c.isprintable() or c.isspace())
    return " ".join(text.split())[:limit]


_GRANT_IGNORED = ("description", "timeout")  # the same two keys `consent.command_key` leaves out of the grant
_PATH_KEYS = ("file_path", "notebook_path", "path")


_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TYPE_TAGS = ((bool, "bool"), (int, "number"), (float, "number"), (type(None), "null"))
_INDENT = "  "


def _indented(text: str) -> str:
    return text.replace("\n", "\n" + _INDENT)


def _shown(tool: str, tool_input: dict) -> str | None:
    """What the password window displays — everything the grant covers (`consent.command_key`: every key of the input
    except `description` and `timeout`): the main field first (the Bash command, or the tool and its path), then every
    other key, sorted, as `key: value` (long or multi-line text goes on its own lines after a `key:` header; a value
    that is not a string as `key (bool|number|null): <JSON>`, so `1` and `"1"` differ). Only real keys start at column
    0: every continuation line of the main field and every line of a block value is indented by two spaces. The text
    itself is never altered (the grant hashes the original input). None when a value is not a scalar or a key is not a
    plain identifier: it cannot be shown plainly."""
    command = tool_input.get("command")
    if tool == "Bash" and isinstance(command, str) and command:
        main_key, main = "command", command
    else:
        main_key = next((k for k in _PATH_KEYS if isinstance(tool_input.get(k), str) and tool_input[k]), None)
        main = f"{tool} {tool_input[main_key]}" if main_key else tool
    lines = [_indented(main)]
    for key in sorted(k for k in tool_input if k not in _GRANT_IGNORED and k != main_key):
        value = tool_input[key]
        if not (isinstance(key, str) and _KEY.fullmatch(key)):
            return None
        if isinstance(value, str):
            if "\n" in value or len(value) > 80:
                lines.append(f"{key}:\n{_INDENT}{_indented(value)}")
            else:
                lines.append(f"{key}: {value}")
            continue
        tag = next((t for kind, t in _TYPE_TAGS if isinstance(value, kind)), None)
        if tag is None:
            return None
        lines.append(f"{key} ({tag}): {json.dumps(value)}")
    return "\n".join(lines)


# Letters that pass for ASCII or punctuation in the window: dotless i, kra (k), long s (f), n preceded by apostrophe.
_CONFUSABLE = frozenset("\u0131\u0138\u017f\u0149")


def _allowed_char(c: str) -> bool:
    """ASCII text, newline, tab and Latin letters with diacritics (U+00C0–U+017F, Latin-1 Supplement and Extended-A,
    without the few that look like ASCII); nothing that can render blank, hide text or pass for another character."""
    if c in "\n\t" or "\x20" <= c <= "\x7e":
        return True
    return "\u00c0" <= c <= "\u017f" and unicodedata.category(c).startswith("L") and c not in _CONFUSABLE


_BLANK_LINES = re.compile(r"\A[ \t]*\n|\n[ \t]*\n[ \t]*\n|\n[ \t]*\Z")


def _plainly_shown(shown: str | None) -> bool:
    """The password window is a small scrolled box: only text that can be read whole is shown — an allowlist of characters
    and limits on length, lines, line length (indentation included) and blanks: no run of more than 8 spaces or tabs, no
    two blank lines in a row and no blank first or last line (padding hides the tail below the fold)."""
    if shown is None or len(shown) > SHOWN_MAX or not all(_allowed_char(c) for c in shown):
        return False
    lines = shown.split("\n")
    return (
        len(lines) <= SHOWN_LINES
        and all(len(x) <= SHOWN_LINE for x in lines)
        and not re.search(r"[ \t]{%d,}" % (SHOWN_RUN + 1), shown)
        and not _BLANK_LINES.search(shown)
    )


def _snippet(tool: str, tool_input: dict) -> str:
    for key in ("command", "file_path", "notebook_path", "path", "pattern"):
        value = tool_input.get(key)
        if isinstance(value, str) and value:
            return _plain(value, SNIPPET_MAX)
    return ""


WRAP_HINT = (
    "Consent: piigate asks about a Bash command only in a form whose errors and exit code are part of the filtered "
    "output — to ask the human, re-issue the command exactly as:\n"
)


def _wrapped_inner(command) -> str | None:
    """The inner command of the consent wrapper (`consent.wrapped_inner`) when it is also plain text by the password
    window's rules (no CR, no control or look-alike characters, limits); otherwise None — not the wrapper."""
    from piigate import consent

    inner = consent.wrapped_inner(command)
    return inner if inner is not None and _plainly_shown(inner) else None


def _wrap_hint(text: str, command: str) -> str:
    """The denial text, and the wrapped command to retry with — only when that form is the wrapper and fits the
    password window's limits (otherwise the denial alone)."""
    from piigate import consent

    wrapped = consent.wrap(command)
    if _wrapped_inner(wrapped) is None or not _plainly_shown(_shown("Bash", {"command": wrapped})):
        return text
    return f"{text} {WRAP_HINT}{wrapped}"


def _consent_or_deny(cfg: dict, data: dict, tool: str, reason) -> dict:
    """A denial with an ordinary label becomes a question to the human (permission dialog, or a password window where
    there is no permission dialog); everything else — hard labels, no label, no session, consent off, an unknown mode,
    any failure — is the denial as before."""
    label = getattr(reason, "label", None)  # before any `str` operation: it does not survive them
    denial = {"hook": "gate", "tool": tool, "decision": "deny", "reason": denial_kind(reason)}
    try:
        from piigate import consent

        session_id = data.get("session_id")
        mode = data.get("permission_mode")
        tool_input = data.get("tool_input") or {}
        if (
            not consent.enabled(cfg)
            or not consent_tool(cfg, tool)
            or (tool == "Bash" and not consent.bash_keys_ok(tool_input))
            or consent.is_hard(reason)
            or not isinstance(session_id, str)
            or not session_id
            or mode not in consent.ASK_MODES | consent.PASSWORD_MODES
        ):
            _log(denial)
            return _deny(reason)
        if tool == "Bash" and _wrapped_inner(tool_input["command"]) is None:
            text = _plain(str(reason), 4000)
            if consent.wrapped_inner(tool_input["command"]) is not None:
                # the wrapper, but its command cannot be shown plainly (control or look-alike characters, limits)
                _log({"hook": "gate", "tool": tool, "decision": "consent-not-plain", "label": label})
                return _deny(f"{text} {NOT_PLAIN}")
            # Bash outside the wrapper: the plain denial, plus the exact form that can be asked about (when it is one)
            _log({"hook": "gate", "tool": tool, "decision": "consent-not-wrapped", "label": label})
            return _deny(_wrap_hint(text, tool_input["command"]))
        key = _consent_key(data, session_id, tool)
        store = consent.Store(session_id)
        if store.is_granted(key):
            _log({"hook": "gate", "tool": tool, "decision": "consent-reused", "label": label})
            return None
        snippet = _snippet(tool, tool_input)
        text = _plain(str(reason), 4000)
        warning = OPAQUE_WARNING if consent.is_opaque(reason) else ""
        if mode in consent.ASK_MODES:
            tool_use_id = data.get("tool_use_id")
            if not (isinstance(tool_use_id, str) and tool_use_id):
                # the pending entry is bound to this call's id; without it a later allowed call could promote it
                _log({**denial, "consent": "no-tool-use-id"})
                return _deny(reason)
            store.add_pending(key, tool_use_id)
            _log({"hook": "gate", "tool": tool, "decision": "consent-asked", "label": label})
            return {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "ask",
                    "permissionDecisionReason": f"{warning}{text}{ASK_NOTE} {tool}: {snippet}"[:4000],
                }
            }
        shown = _shown(tool, tool_input)
        if not _plainly_shown(shown):
            _log({"hook": "gate", "tool": tool, "decision": "consent-not-plain", "label": label})
            return _deny(f"{text} {NOT_PLAIN}")
        opaque = OPAQUE_SHORT if warning else ""
        size = f"(the command below: {shown.count(chr(10)) + 1} lines, {len(shown)} characters)"
        description = f"{opaque}piigate asks to allow this {tool} {size}. {DIALOG_NOTE}"
        result = consent.confirm_password(description[: consent.REASON_MAX], shown=shown)
        if result == "granted":
            store.grant(key)
            _log({"hook": "gate", "tool": tool, "decision": "consent-granted", "label": label})
            return None
        detail = getattr(result, "detail", "")
        _log({"hook": "gate", "tool": tool, "decision": f"consent-{result}", "label": label, "why": detail or None})
        return _deny(f"{text} Consent: {result}{f' — {detail}' if detail else ''}.")
    except Exception as e:  # noqa: BLE001 — fail closed: the denial stands
        _log({**denial, "consent": "consent-unavailable", "error": type(e).__name__})
        return _deny(reason)


# Mail identifiers (issue #33). A Message-ID looks like an e-mail address and a folder URI holds the account
# (`imap://user%40domain@host/…`), so the text filter would turn them into EMAIL_n and the tool could not find the
# message. Before filtering, address-like values of identifier fields in a mail result become opaque handles
# `MAILREF_n` (own numbering, never a content pseudonym); the gate restores only those handles, only in identifier
# parameters. A sender controls the Message-ID, so a handle must not be linkable to EMAIL_n/PERSON_n elsewhere.
MAIL_RESULT_ID_FIELDS = frozenset({"id", "messageId", "folderPath", "dupLocations"})
MAIL_ID_FIELDS = frozenset({"messageId", "messageIds", "folderPath", "messages", "accountId", "contactId", "calendarId"})


def mail_handles(parsed, pseudonym_map):
    """A parsed mail result with address-like identifier values replaced by `MAILREF_n` handles."""

    def walk(v, in_id: bool):
        if isinstance(v, str):
            return pseudonym_map.mail_handle(v) if in_id and "@" in v else v
        if isinstance(v, list):
            return [walk(x, in_id) for x in v]
        if isinstance(v, dict):
            return {k: walk(x, in_id or k in MAIL_RESULT_ID_FIELDS) for k, x in v.items()}
        return v

    return walk(parsed, False)


AUTO_MODE_DENIAL = (
    "[piigate] In auto mode the MAILREF handles cannot be restored (a hook that changes a call's input makes auto mode "
    "refuse it). {instead}"
)


def mail_input(tool_input: dict, tool: str = "", permission_mode: str | None = None) -> dict | None:
    """PreToolUse of a mail MCP tool: `MAILREF_n` handles in identifier parameters → the identifiers (`updatedInput`).
    Content pseudonyms are never restored: an MCP error reaches the model without the PostToolUse filter (#39), and a
    tool may echo its input there ("Folder not found: …"). No permission decision — the normal permission flow stays,
    evaluated on the restored input. In auto mode (`permission_mode` of the hook input) Claude Code refuses every call
    whose input a hook changed (issue #42), so instead of `updatedInput` the call is denied with the way that works:
    `piigate_mail_get`, which resolves the handles itself."""
    from piigate.pseudonym_map import MAIL_HANDLE_RE, PseudonymMap

    ids = {k: v for k, v in tool_input.items() if k in MAIL_ID_FIELDS}
    if not MAIL_HANDLE_RE.search(json.dumps(ids, ensure_ascii=False)):
        return None
    pseudonym_map = PseudonymMap()

    def restore(v):
        if isinstance(v, str):
            return pseudonym_map.reverse_mail_handles(v)
        if isinstance(v, list):
            return [restore(x) for x in v]
        if isinstance(v, dict):  # getMessages: messages[] = {messageId, folderPath}
            return {k: restore(x) if k in MAIL_ID_FIELDS else x for k, x in v.items()}
        return v

    updated = {k: restore(v) if k in MAIL_ID_FIELDS else v for k, v in tool_input.items()}
    if updated == tool_input:
        return None
    if permission_mode == "auto":
        instead = (
            "Instead: piigate_mail_get(message_id=<the id as shown>, folder_path=<the folderPath as shown>) — it opens the "
            "message with the same filter."
            if tool.endswith("getMessage")
            else "Open one message with piigate_mail_get(message_id=<the id as shown>, folder_path=<the folderPath as shown>); "
            "other mail tools need the identifiers, so ask the user to run this step outside auto mode."
        )
        _log({"hook": "gate", "decision": "mail-ids-auto-mode-denied"})
        return _deny(AUTO_MODE_DENIAL.format(instead=instead))
    _log({"hook": "gate", "decision": "mail-ids-restored"})
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": updated}}


def _shadow(cfg: dict, data: dict, reason: str | None) -> None:
    """Shadow mode (piigate/shadow.py): the syntax-tree gate judges the same command in a forked child, after the decision
    above; only counts are kept. The old gate's result is final — nothing here may raise, wait or change it."""
    try:
        if not cfg.get("shell_shadow"):
            return
        from piigate import shadow  # lazily: an import error must not touch the hook

        command = (data.get("tool_input") or {}).get("command")
        if isinstance(command, str):
            shadow.observe(cfg, data.get("cwd", ""), command, reason)
    except BaseException:  # noqa: BLE001, S110 — even a SystemExit of the shadow must not reach the decision
        pass


def denial_kind(reason: str) -> str:
    """Denial category and rule for the log — without paths or file names (they may contain data). The substrings
    match the messages in piigate/gate.py and piigate/project.py — keep them in sync."""
    categories = (
        ("output does not go through the filter", "unfiltered-tool"),
        ("sensitive data directory", "sensitive-dir"),
        ("database query", "ssh-query"),
        ("pseudonym map", "filter-files"),
        ("filter file", "filter-files"),
        ("disabled in Bash", "mcp-piigate"),
        ("holds only the piigate marker", "marker-dir"),
    )
    category = next((k for regex, k in categories if regex in reason), "data-file")
    rule = reason.split(";", 1)[1].split(". Instead", 1)[0] if ";" in reason else ""
    rule = re.sub(r"`[^`]*`|\S*[/~]\S*|\([^)]*\)", "…", rule).strip()[:120]
    return f"{category}: {rule}" if rule else category


def _mcp_blocks(response) -> list:
    """MCP result blocks (a list or {content: [...]}) → list of blocks."""
    if isinstance(response, dict) and isinstance(response.get("content"), list):
        return response["content"]
    if isinstance(response, list):
        return response
    if isinstance(response, str):
        return [{"type": "text", "text": response}]
    return [{"type": "text", "text": json.dumps(response, ensure_ascii=False)}]


ENCODED_RUN = re.compile(
    r"(?:=[0-9A-F]{2}){2,}"  # quoted-printable bytes (UTF-8 letters: =C5=82)
    r"|[A-Za-z0-9+/]{40,}={0,2}"  # base64
    r"|(?:%[0-9A-Fa-f]{2}){2,}"  # percent-encoding
)


ENTITY_RE = re.compile(r"&(?:#\d{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")


def _without_entities(v):
    """HTML entities in the strings of a mail result → the characters (an HTML body: `&nbsp;`, `&#347;`), so that the
    rules and NER see whole words and numbers."""
    if isinstance(v, str):
        return ENTITY_RE.sub(lambda m: html.unescape(m.group()), v)
    if isinstance(v, list):
        return [_without_entities(x) for x in v]
    if isinstance(v, dict):
        return {k: _without_entities(x) for k, x in v.items()}
    return v


def _filtered_mail_block(t: str, cfg: dict, pseudonym_map) -> tuple[str, dict[str, int]]:
    """One mail MCP text block through the filter. A raw RFC 2822 source (the whole block, or a JSON field such as
    `rawSource`) is rendered exactly like `piigate_show` of an .eml: decoded body, attachment list without content.
    Quoted-printable (`=C5=82`) and base64 would otherwise hide names from the rules and NER, and the same values get
    the same pseudonyms in both tools."""
    from piigate import files, text

    def show(raw: str) -> str:
        return files.describe_data("message.eml", files.raw_mail_bytes(raw), cfg, source="mail", pseudonym_map=pseudonym_map)

    if files.looks_like_raw_mail(t):
        return show(t), {}
    try:
        parsed = json.loads(t)
    except ValueError:
        parsed = None
    raw = [k for k, v in parsed.items() if isinstance(v, str) and files.looks_like_raw_mail(v)] if isinstance(parsed, dict) else []
    if parsed is not None:
        # identifiers → handles first (#33); the JSON is then filtered with the letters themselves: \uXXXX escapes
        # (an ASCII-only serializer) hide `Bogumiła` from the rules and NER, and a replacement could cut one in half
        parsed = mail_handles(parsed, pseudonym_map)
    if not raw:
        t = _without_entities(t) if parsed is None else json.dumps(_without_entities(parsed), ensure_ascii=False)
        return text.filter_text(t, cfg, source="mail", pseudonym_map=pseudonym_map)
    rest = {k: v for k, v in parsed.items() if k not in raw}
    head, counts = text.filter_text(json.dumps(_without_entities(rest), ensure_ascii=False), cfg, source="mail", pseudonym_map=pseudonym_map)
    return head + "\n\n" + "\n".join(show(parsed[k]) for k in raw), counts


def _hide_encoded(t: str) -> str:
    """Last line of defence: encoded runs left after decoding could carry data past the filter — hidden."""
    return ENCODED_RUN.sub("[encoded content hidden by piigate]", t)


CONSENT_TOOLS = frozenset({"Bash", "Read", "Grep"})  # tools whose output reaches `output_filter` (PostToolUse matcher)


def consent_tool(cfg: dict, tool: str) -> bool:
    """Only a tool whose output passes `output_filter` may get consent: Bash, Read, Grep and the MCP tools of
    `unfiltered_tools`. Everything else (Glob, Edit, Write, NotebookEdit…) returns its output unfiltered. The gate
    (PreToolUse) and `_consented` (PostToolUse) both use this one decision."""
    if tool in CONSENT_TOOLS:
        return True
    if not tool.startswith("mcp__"):
        return False
    try:
        from piigate import gate as gate_mod

        return gate_mod.unfiltered_entry(gate_mod.unfiltered_tools(cfg), tool) is not None
    except Exception:  # noqa: BLE001 — fail closed
        return False


def _consent_key(data: dict, session_id: str, tool: str) -> str:
    """`consent.command_key` of the call: the session, the working directory, the tool and its input."""
    from piigate import consent

    cwd = data.get("cwd")
    return consent.command_key(session_id, tool, data.get("tool_input") or {}, cwd if isinstance(cwd, str) else "")


def _consented(cfg: dict, data: dict, tool: str) -> bool:
    """True when this very call went through on human consent: the gate left this call (its `tool_use_id`) pending
    and its PostToolUse now proves it ran (`promote_pending`), or the key was granted earlier in this session. Another
    call with the same text — allowed by the gate for another reason — promotes nothing. Any failure — no session, a
    Store error — means "not consented": the output is handled as it was before."""
    session_id = data.get("session_id")
    if not isinstance(session_id, str) or not session_id or not consent_tool(cfg, tool):
        return False
    try:
        from piigate import consent

        key = _consent_key(data, session_id, tool)
        store = consent.Store(session_id)
        return bool(store.promote_pending(key, data.get("tool_use_id")) or store.is_granted(key))
    except Exception:  # noqa: BLE001 — fail closed: the usual (stricter) handling applies
        return False


def _consent_mismatch(cfg: dict, data: dict, tool: str) -> bool:
    """True when this call's `tool_use_id` is pending for another key (what the human was asked about is not what
    came back): the output is hidden, neither promoted nor handled as an ordinary call. A Store error counts as no."""
    session_id = data.get("session_id")
    if not isinstance(session_id, str) or not session_id or not consent_tool(cfg, tool):
        return False
    try:
        from piigate import consent

        return consent.Store(session_id).pending_mismatch(_consent_key(data, session_id, tool), data.get("tool_use_id"))
    except Exception:  # noqa: BLE001 — as `_consented`
        return False


def _consented_output(tool: str, resp, cfg: dict) -> dict:
    """The result of a consented call: every string leaf passes the full pseudonym filter, the sensors and the
    encoded-run guard. An unknown shape or any failure (the engine down included) hides the output — never a raw one."""
    from piigate import FilterError, sensors, text
    from piigate.pseudonym_map import PseudonymMap

    pseudonym_map = PseudonymMap()
    overall: dict[str, int] = {}

    def run(t: str) -> str:
        if not t:
            return t
        t, counts = text.filter_text(text.without_unicode_escapes(t), cfg, pseudonym_map=pseudonym_map)
        for k, v in counts.items():
            overall[k] = overall.get(k, 0) + v
        t, n = sensors.mask(t, cfg)
        if n:
            overall["SENSOR"] = overall.get("SENSOR", 0) + n
        return _hide_encoded(t)

    def leaves(value):
        if isinstance(value, str):
            return run(value)
        if isinstance(value, list):
            return [leaves(v) for v in value]
        if isinstance(value, dict):
            return {k: leaves(v) for k, v in value.items()}
        return value

    try:
        if tool == "Read":
            file = resp.get("file") if isinstance(resp, dict) else None
            if resp.get("type") != "text" or not isinstance(file, dict) or not isinstance(file.get("content"), str):
                raise ValueError("unknown Read response shape")  # notebook, PDF, image…: nothing is filtered, so nothing is shown
            result = json.loads(json.dumps(resp))
            result["file"]["content"] = run(file["content"])
        elif tool in ("Bash", "Grep"):
            if not isinstance(resp, dict):
                raise ValueError("unknown response shape")
            result = leaves(resp)
        elif tool.startswith("mcp__"):
            result = []
            for b in _mcp_blocks(resp):
                if isinstance(b, dict) and b.get("type") == "text":
                    result.append({"type": "text", "text": run(str(b.get("text", "")))})
                else:
                    kind = b.get("type") if isinstance(b, dict) else type(b).__name__
                    result.append({"type": "text", "text": f"[piigate: skipped block {kind}]"})
        else:
            raise ValueError("unexpected tool")
    except Exception as e:  # noqa: BLE001 — deny by default
        _log({"hook": "filter", "tool": tool, "decision": "consent-filtered", "hidden": True, "error": type(e).__name__})
        detail = str(e) if isinstance(e, FilterError) else describe_error(e)
        return _replacement(
            error_result(tool, resp, ERROR_MESSAGE.format(error=f"output hidden — the filter is unavailable ({detail})"))
        )
    _log({"hook": "filter", "tool": tool, "decision": "consent-filtered", "pseudonyms": overall})
    return _replacement(result)


def output_filter(data: dict):
    from piigate import gate as gate_mod
    from piigate import sensors, config, text
    from piigate.pseudonym_map import PseudonymMap

    from piigate import project

    cfg = config.load(data.get("cwd") or None)
    tool = data.get("tool_name", "")
    resp = data.get("tool_response")
    inp = data.get("tool_input") or {}
    mail = is_mail_tool(tool, cfg)
    unfiltered = gate_mod.unfiltered_entry(gate_mod.unfiltered_tools(cfg), tool)
    if tool.startswith("mcp__") and not mail and not unfiltered:
        return None  # the hook matches every MCP tool; only mail and `unfiltered_tools` outputs are filtered
    if reason := project.error_denial(cfg, tool, inp, data.get("cwd", "")):
        # the gate should have denied (invalid project filter file) — the output is withheld
        return _replacement(error_result(tool, resp, ERROR_MESSAGE.format(error=reason)))
    if (cfg.get("project") or {}).get("error") and tool == "Read" and isinstance(resp, dict):
        # exempt read of the invalid project file: its content still goes through the rules (it may have been swapped)
        from piigate import verdict

        file = resp.get("file")
        content = file.get("content") if isinstance(file, dict) else None
        if not isinstance(content, str) or verdict.check_text(content, cfg):
            return _replacement(
                error_result("Read", resp, ERROR_MESSAGE.format(error="the project filter file contains personal data"))
            )

    # mail (e.g. Thunderbird MCP): every text block through the full text filter
    if not mail and _consent_mismatch(cfg, data, tool):
        _log({"hook": "filter", "tool": tool, "decision": "consent-mismatch", "hidden": True})
        return _replacement(
            error_result(tool, resp, ERROR_MESSAGE.format(error="output hidden — the call differs from the one you were asked about"))
        )
    if not mail and _consented(cfg, data, tool):
        # a call the gate would deny went through on human consent: its output is never withheld, never raw — every
        # text field passes the full pseudonym filter (after the project-file check above: an invalid file wins)
        return _consented_output(tool, resp, cfg)
    if mail:
        pseudonym_map = PseudonymMap()
        blocks = []
        overall: dict[str, int] = {}
        for b in _mcp_blocks(resp):
            if isinstance(b, dict) and b.get("type") == "text":
                t, counts = _filtered_mail_block(str(b.get("text", "")), cfg, pseudonym_map)
                t = _hide_encoded(t)
                for k, v in counts.items():
                    overall[k] = overall.get(k, 0) + v
                blocks.append({"type": "text", "text": t})
            else:
                blocks.append(
                    {
                        "type": "text",
                        "text": f"[piigate: skipped block {b.get('type') if isinstance(b, dict) else type(b).__name__}]",
                    }
                )
        blocks.append({"type": "text", "text": text.summary(overall)})
        _log({"hook": "filter", "tool": tool, "decision": "mail", "pseudonyms": overall})
        return _replacement(blocks)

    # output of an unfiltered MCP tool (the gate allowed it on a non-sensitive directory): sensors as for Bash
    if unfiltered:
        blocks, n = [], 0
        for block in _mcp_blocks(resp):
            if isinstance(block, dict) and block.get("type") == "text":
                t, k = sensors.mask(str(block.get("text", "")), cfg)
                n += k
                blocks.append({"type": "text", "text": t})
            elif isinstance(block, dict) and block.get("type") in ("image", "audio"):
                blocks.append(block)
            else:  # an embedded resource, a link, an unknown block: text may sit in any of its fields
                block, k = sensors.mask_leaves(block, cfg)
                n += k
                blocks.append(block)
        if n:
            _log({"hook": "filter", "tool": tool, "decision": "sensors", "count": n})
            return _replacement(blocks)
        return None

    b = gate_mod.Gate(cfg, data.get("cwd", ""))
    if tool == "Read" and isinstance(resp, dict):
        path = inp.get("file_path", "")
        if b.path_kind(path) in ("protected", "sensitive", "extension"):
            # the gate should have denied — if the read got through (e.g. gate disabled), the content is withheld
            _log({"hook": "filter", "tool": tool, "decision": "sensitive-read-blocked"})
            return _replacement(
                error_result(
                    "Read",
                    resp,
                    ERROR_MESSAGE.format(error="read of a sensitive file bypassing the gate — use `piigate show`"),
                )
            )
        file = resp.get("file")
        if b.has_extension(path) and isinstance(file, dict) and isinstance(file.get("content"), str):
            # the gate allowed a file with clean content — check what actually came back (the file may have changed)
            from piigate import verdict

            if counter := verdict.check_text(file["content"], cfg):
                _log({"hook": "filter", "tool": tool, "decision": "personal-content", "pseudonyms": counter})
                return _replacement(
                    error_result(
                        "Read",
                        resp,
                        ERROR_MESSAGE.format(
                            error=f"the file contains personal data ({verdict.describe_counter(counter)}) — use piigate_show"
                        ),
                    )
                )
        if isinstance(file, dict) and isinstance(file.get("content"), str):
            new_text, n = sensors.mask(file["content"], cfg)
            if n:
                w = json.loads(json.dumps(resp))
                w["file"]["content"] = new_text
                _log({"hook": "filter", "tool": tool, "decision": "sensors", "count": n})
                return _replacement(w)
            return None
        if resp.get("type") in ("image", "pdf"):
            return None
        return _masked_result(tool, resp, cfg)  # a notebook (cells and their outputs), an unknown shape

    if tool == "Bash" and isinstance(resp, dict):
        command = inp.get("command", "")
        reason = b.bash(command, files=False)
        if reason:  # the gate would have denied — should not happen; the output is withheld
            return _replacement(error_result("Bash", resp, ERROR_MESSAGE.format(error="command with a sensitive source")))
        if b.touches_extension(command):
            from piigate import verdict

            output = "\n".join(str(resp.get(p) or "") for p in ("stdout", "stderr"))
            if counter := verdict.check_text(output, cfg):
                _log({"hook": "filter", "tool": tool, "decision": "personal-content", "pseudonyms": counter})
                error = f"the output contains personal data ({verdict.describe_counter(counter)}) — use piigate_show / `| piigate text`"
                return _replacement(error_result("Bash", resp, ERROR_MESSAGE.format(error=error)))
    return _masked_result(tool, resp, cfg)


def _masked_result(tool: str, resp, cfg: dict) -> dict | None:
    """The result with the sensors run over every text in it, or None when they hide nothing."""
    from piigate import sensors

    masked, n = sensors.mask_leaves(resp, cfg)
    if not n:
        return None
    _log({"hook": "filter", "tool": tool, "decision": "sensors", "count": n})
    return _replacement(masked)


def _location(e: Exception) -> str:
    """File:line of the error (no content) for the log."""
    import traceback

    tb = traceback.extract_tb(e.__traceback__)
    return f"{Path(tb[-1].filename).name}:{tb[-1].lineno}" if tb else ""


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    try:
        data = json.load(sys.stdin)
    except Exception as e:  # noqa: BLE001
        data = {}
        error = f"invalid hook input: {e}"
    else:
        error = None
    try:
        if error:
            raise RuntimeError(error)
        result = gate(data) if mode == "gate" else output_filter(data) if mode == "filter" else None
        if mode not in ("gate", "filter"):
            raise RuntimeError(f"unknown hook mode: {mode}")
    except Exception as e:  # noqa: BLE001 — deny by default on any error
        description = describe_error(e)
        _log(
            {
                "hook": mode,
                "tool": data.get("tool_name"),
                "decision": "error",
                "error": description[:300],
                "location": _location(e),
            }
        )
        if mode == "gate":
            result = _deny(
                f"piigate: gate error ({description}) — call blocked (deny by default). Diagnosis: `piigate status`."
            )
        else:
            result = _replacement(
                error_result(data.get("tool_name", ""), data.get("tool_response"), ERROR_MESSAGE.format(error=description))
            )
    if result:
        sys.stdout.write(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
