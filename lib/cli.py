"""piigate — viewing sensitive data through the filter (for the agent) and reversing pseudonyms (for a human only).

Every error → a message without data and exit code 3; the output never contains the unfiltered original.
"""

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from piigate import FilterError, admin, analysis, anonymization, config, consent, files, project, system, table, text, engines
from piigate.pseudonym_map import PseudonymMap

HELP = """\
piigate — sensitive data (PHI/PII) through a filter before it reaches the model.

  piigate show FILE [--rows N] [--attachment N]  CSV/XLSX/ODS → structure; PDF/EML/DOCX/ODT/TXT → text with pseudonyms
  piigate list DIR                               files with filtered names and numbers
  piigate show DIR --number N                    file no. N from `piigate list DIR`
  COMMAND 2>&1 | piigate table [--rows N]        SQL/CSV/TSV result from stdin → structure (not recognized = denied)
  COMMAND 2>&1 | piigate text [--source S]       text from stdin → pseudonyms (S: mail, files, prod)
  piigate anonymize FILE [-o DIR] [--mask-columns A,B]
                                                 anonymized copy (CSV/TXT, the same pseudonyms) in ~/Anonymized-data
  piigate analyze FILE [--question "…"] [-o DIR] a local model reads the original: which sensitive data,
                                                 a summary without it, an answer + an anonymized copy
  piigate analyze --mail "QUERY" [--number N] [--question "…"]
                                                 the same for a Thunderbird mail (with attachments)
  piigate mcp-wrap -- SERVER [ARGS…]             run a mail MCP server so its errors go through the output filter
                                                 (in .mcp.json; `--check`: the wrapper is available)
  piigate status                                 Presidio, Ollama, configuration, number of pseudonyms
  piigate project                                project filters (.claude/piigate.json): in force and pending
  piigate project approve                        HUMAN ONLY: the current project file becomes the approved snapshot
                                                 (only then do removed entries stop applying)
  piigate shadow [--skeletons [--top N]]         shadow mode of the Bash gate: counts, and with --skeletons the anonymous
                                                 skeletons of the commands the two gates judged differently (every word
                                                 a class; no commands, no paths, no names)
  piigate shadow-on | shadow-off | shadow-reset  HUMAN ONLY: switch the shadow mode on / off, clear its counts and skeletons
  piigate system update VERSION SHA256 | uninstall
                                                 HUMAN ONLY: the system mode (root, password dialog); the first
                                                 installation is install/system.sh from a clone of the release tag
  piigate settings                               HUMAN ONLY: the settings window (GTK4; changes are saved through the
                                                 root helper, password dialog); needs python3-gobject, GTK 4, libadwaita
  piigate reverse [FILE|-] [-o OUTPUT]           HUMAN ONLY: pseudonyms → originals (in the terminal or into a
                                                 file in a sensitive directory); an agent is denied
"""


def _protected_inodes(cfg: dict) -> set[tuple[int, int]]:
    result = set()
    for k in config.protected_dirs(cfg):
        for p in Path(k).rglob("*") if Path(k).is_dir() else []:
            try:
                st = p.stat()
                result.add((st.st_dev, st.st_ino))
            except OSError:
                pass
    return result


def _input(file: str | None, cfg: dict) -> bytes:
    """A file or stdin — never a filter file (map, key, configuration), also not through a symlink or `< file`."""
    if file and file != "-":
        path = Path(config.expand_tilde(file))
        if files._is_protected(path, cfg):
            raise FilterError("filter file (map, key, configuration) — not accessible")
        return path.read_bytes()
    if sys.stdin.isatty():
        raise FilterError("no data on stdin (use: COMMAND 2>&1 | piigate …)")
    st = os.fstat(sys.stdin.fileno())
    if (st.st_dev, st.st_ino) in _protected_inodes(cfg):
        raise FilterError("stdin is a filter file (map, key, configuration) — not accessible")
    return sys.stdin.buffer.read()


AGENTS = ("claude", "codex", "gemini", "copilot", "aider", "opencode", "ollama")


def _ancestors() -> list[str]:
    """Names and command lines of ancestor processes (/proc) — an agent cannot change them with an environment variable."""
    result = []
    pid = os.getppid()
    for _ in range(64):
        if pid <= 1:
            break
        try:
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
            stat = Path(f"/proc/{pid}/stat").read_text()
        except OSError:
            break
        result.append(cmd)
        pid = int(stat.rsplit(")", 1)[1].split()[1])
    return result


def _agent() -> bool:
    if any(os.environ.get(z) for z in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "AI_AGENT", "CODEX_SANDBOX")):
        return True
    return any(
        Path(k.split(" ", 1)[0]).name.casefold().startswith(AGENTS) or "/claude" in k.split(" ", 1)[0]
        for k in _ancestors()
    )


SUDO = "/usr/bin/sudo"


def admin_argv(ops: list[admin.Op], description: str) -> list[str]:
    """The command that changes the system configuration; the rootwhy dialog shows exactly this argv."""
    return consent.sudo_argv(project.ADMIN, "set", *admin.format_ops(ops), "--opis", description)


def _no_rootwhy(command: str) -> None:
    if config.system_mode():
        print(f"piigate {command}: denied — {consent.NO_ROOT_ROOTWHY} ({consent.ASKPASS_SYSTEM}).", file=sys.stderr)
    else:
        print(
            f"piigate {command}: denied — rootwhy not found in PATH (https://github.com/DragonKing026/rootwhy).",
            file=sys.stderr,
        )


def _run_admin(command: str, argv: list[str], description: str, explain: dict) -> bool:
    """Runs a piigate-admin command through sudo with the root-owned askpass (the dialog lists the whole argv)."""
    if consent.askpass() is None:
        _no_rootwhy(command)
        return False
    result = consent.run_privileged(argv, f"piigate {command}: {description}", explain, need_display=False)
    if result == "granted":
        return True
    if result == "cancelled":
        print(f"piigate {command}: cancelled.", file=sys.stderr)
    elif result == "unavailable":
        print(f"piigate {command}: denied — {getattr(result, 'detail', '') or 'the password dialog could not be run'}.", file=sys.stderr)
    else:
        print(f"piigate {command}: not done — the password was not confirmed or piigate-admin refused (see above).", file=sys.stderr)
    return False


ADMIN_EXPLAIN = {project.ADMIN: "the piigate root helper: it changes the system configuration of the filter; the arguments are the exact change"}


def _confirm(command: str, description: str) -> bool:
    """Human consent: the user's password verified by sudo with the rootwhy dialog (`consent.confirm_password`)."""
    if consent.askpass() is None:
        _no_rootwhy(command)
        return False
    result = consent.confirm_password(f"piigate {command}: {description}", sudo=SUDO, need_display=False)
    if result == "cancelled":
        print(f"piigate {command}: cancelled.", file=sys.stderr)
    elif result == "unavailable":
        why = getattr(result, "detail", "") or "the password dialog could not be run"
        print(f"piigate {command}: denied — {why}.", file=sys.stderr)
    elif result == "refused":
        print(f"piigate {command}: denied — the password was not confirmed (sudo).", file=sys.stderr)
    return result == "granted"


def reverse(arg, cfg: dict) -> int:
    if _agent():
        print(
            "piigate reverse: denied — the command was run by an AI agent. Reversing pseudonyms is for a human only, "
            "in their own terminal (password in the rootwhy dialog).",
            file=sys.stderr,
        )
        return 4
    # the actual protection: the user's password in the rootwhy dialog
    if not _confirm("reverse", f"show the ORIGINAL personal data ({arg.file or 'stdin'}) — pseudonyms to real data."):
        return 4
    content = _input(arg.file, cfg).decode("utf-8", "replace")
    result = PseudonymMap().reverse(content)
    if arg.o:
        dest = Path(config.expand(arg.o))
        if not any(str(dest).startswith(k.rstrip("/") + "/") for k in config.sensitive_dirs(cfg)):
            print(
                "piigate reverse: -o only into a sensitive directory (e.g. ~/Sensitive-data/…) — the model cannot reach it there.",
                file=sys.stderr,
            )
            return 2
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(result)
        print(f"saved: {dest}", file=sys.stderr)
        return 0
    if not sys.stdout.isatty():
        print(
            "piigate reverse: output only to a terminal or with -o into a sensitive directory (not to a pipe or a file).",
            file=sys.stderr,
        )
        return 2
    sys.stdout.write(result)
    return 0


def _source_file(arg, cfg: dict) -> Path:
    """File to anonymize/analyze: a regular file (or a number from `piigate list`), not a filter file, up to 100 MB."""
    if not arg.file:
        raise FilterError(f"give a file: piigate {arg.command} FILE")
    path = Path(config.expand_tilde(arg.file))
    if arg.number is not None:
        path = files.file_from_list(path, arg.number, cfg)
    if files._is_protected(path, cfg):
        raise FilterError("filter file (map, key, configuration) — not accessible")
    if not path.is_file():
        raise FilterError("no such file (or it is a directory — use piigate list and --number)")
    if path.stat().st_size > files.FILE_LIMIT:
        raise FilterError("file over 100 MB")
    return path


def _project_description(p: dict) -> list[str]:
    if p.get("error"):
        return [f"project filters {p['file']}: ERROR — {p['error']} (the filter denies everything in the project)"]
    result = [
        f"project filters {p['file']} (the union of the file and the approved snapshot applies):",
        "  patterns: " + (", ".join(f"{w['label']} = {w['pattern']}" for w in p["patterns"]) or "—"),
    ]
    result += [f"  {field_name}: {', '.join(p[field_name]) or '—'}" for field_name in project.LIST_FIELDS]
    if p["pending"]:
        result.append(
            "  removed from the file, still in force until `piigate project approve` (human): "
            + json.dumps(p["pending"], ensure_ascii=False)
        )
    return result


def _project_approve_system(root: str, current: dict) -> int:
    """System mode: `sudo -k -A piigate-admin project-approve <root> <differences…>`; the helper compares the list with
    the real difference, and the dialog shows it."""
    snapshot = project.load_snapshot(root)
    if snapshot is None:
        raise FilterError("no approved snapshot for this project yet (the filter creates it on first use)")
    expected = admin.snapshot_diff(snapshot, current)
    if not expected:
        print("nothing to approve: the project file equals the approved snapshot")
        return 0
    real = os.path.realpath(root)
    argv = consent.sudo_argv(project.ADMIN, "project-approve", real, *expected)
    if len(expected) > admin.MAX_OPS or sum(len(a.encode("utf-8", "surrogateescape")) for a in argv[consent.SUDO_PREFIX_LEN :]) > admin.MAX_ARGV_BYTES:
        print(
            f"piigate project approve: too many changes for one approval (at most {admin.MAX_OPS} items and "
            f"{admin.MAX_ARGV_BYTES // 1024} KiB) — approve a smaller change in the project file first.",
            file=sys.stderr,
        )
        return 2
    if not _run_admin("project approve", argv, f"project filters {real}: {len(expected)} change(s) listed in the command.", ADMIN_EXPLAIN):
        return 4
    print(f"approved: {Path(real) / project.FILE}")
    return 0


def project_cmd(arg, cfg: dict) -> int:
    p = cfg.get("project")
    if arg.file in (None, "show"):
        print("\n".join(_project_description(p)) if p else f"no project filters ({project.FILE} in a parent directory)")
        return 0
    if arg.file != "approve":
        raise FilterError("usage: piigate project [show|approve]")
    if _agent():
        print(
            "piigate project approve: denied — the command was run by an AI agent. Approval (removing entries from the "
            "project filters) is for a human only, in their own terminal.",
            file=sys.stderr,
        )
        return 4
    root = project.find(os.getcwd())
    if root is None:
        raise FilterError(f"no {project.FILE} in a parent directory")
    current = project.load_current(root)
    if config.system_mode():
        return _project_approve_system(root, current)
    try:
        old = project.load_snapshot(root) or {}
    except FilterError:
        old = {}
    removed = project.missing(current, old)
    if not _confirm(
        "project approve",
        f"project filters {root} — will stop applying: {json.dumps(removed, ensure_ascii=False) or '—'}.",
    ):
        return 4
    project.approve(root)
    print(f"approved: {Path(root) / project.FILE}")
    return 0


SYSTEM_SH = "/opt/piigate/current/install/system.sh"
SYSTEM_EXPLAIN = {SYSTEM_SH: "the piigate installer: it replaces or removes the system installation of the filter (the arguments say which release)"}


def system_cmd(arg) -> int:
    """`piigate system update VERSION SHA256 | uninstall` — through sudo, the root-owned installer of the installed
    copy. The first installation is `install/system.sh install …` from a fresh clone of the release tag (SECURITY.md)."""
    if _agent():
        print(
            "piigate system: denied — the command was run by an AI agent. Installing, updating or removing the system "
            "mode is for a human only, in their own terminal (password in the rootwhy dialog).",
            file=sys.stderr,
        )
        return 4
    sub = arg.file or ""
    rest = list(arg.rest)
    if sub == "update" and len(rest) == 2:
        try:
            system._check_args(rest[0], rest[1])
        except system.InstallError as e:
            print(f"piigate system: {e}", file=sys.stderr)
            return 2
        what = f"update the system installation to piigate {rest[0]} (release sha256 {rest[1]})."
    elif sub == "uninstall" and not rest:
        what = "remove the system installation (the settings go back to your own configuration file, only if you have none)."
    else:
        print(
            "usage: piigate system update VERSION SHA256 | uninstall\n"
            "first installation: run install/system.sh install VERSION SHA256 [ROOTWHY-VERSION] [--documents DIR] from a fresh clone of the release tag",
            file=sys.stderr,
        )
        return 2
    if not config.system_mode():
        print("piigate system: system mode is not installed (first installation: install/system.sh from a clone of the release tag).", file=sys.stderr)
        return 1
    return 0 if _run_admin(f"system {sub}", consent.sudo_argv(SYSTEM_SH, sub, *rest), what, SYSTEM_EXPLAIN) else 4


def settings_cmd(arg) -> int:
    """`piigate settings` — the settings window. `gi` is imported here and only here (the gate never loads it)."""
    if _agent():
        print(
            "piigate settings: denied — the command was run by an AI agent. The settings window is for a human only.",
            file=sys.stderr,
        )
        return 4
    if arg.file or arg.rest:
        print("usage: piigate settings", file=sys.stderr)
        return 2
    try:
        from piigate.gui import window
    except (ImportError, ValueError) as e:  # gi or the typelibs are missing
        print(f"piigate settings: GTK 4 and libadwaita for Python are needed (python3-gobject, libadwaita): {e}", file=sys.stderr)
        return 1
    return window.run(admin_argv, ADMIN_EXPLAIN)


def shadow_cmd(arg, cfg: dict) -> int:
    from piigate import shadow

    if arg.command == "shadow" and arg.skeletons:
        print(shadow.skeleton_report(arg.top))
        return 0
    if arg.command == "shadow":
        print(shadow.report())
        where = (
            f"`shell_shadow` in {config.SYSTEM_DIR / 'config.json'} (the settings window); {config.config_dir() / 'config.json'} is only the user overlay"
            if config.system_mode()
            else f"`shell_shadow` in {config.config_dir() / 'config.json'}"
        )
        print(f"shadow mode: {'ON' if shadow.enabled(cfg) else 'off'} ({where})")
        return 0
    if _agent():
        print(
            f"piigate {arg.command}: denied — the command was run by an AI agent. Switching the shadow mode or clearing its counts and skeletons "
            "is for a human only, in their own terminal.",
            file=sys.stderr,
        )
        return 4
    what = {"shadow-on": "switch the shadow mode ON (the new gate will judge every Bash command next to the old one; it keeps counts and anonymous skeletons)",
            "shadow-off": "switch the shadow mode off", "shadow-reset": "delete the shadow counts and skeletons"}[arg.command]
    if config.system_mode() and arg.command in ("shadow-on", "shadow-off"):
        op = admin.Op("shell_shadow", "=", "true" if arg.command == "shadow-on" else "false")
        if not _run_admin(arg.command, admin_argv([op], what), what, ADMIN_EXPLAIN):
            return 4
        print(f"shell_shadow = {op.value} in {config.SYSTEM_DIR / 'config.json'}")
        return 0
    if not _confirm(arg.command, what):
        return 4
    if arg.command == "shadow-reset":
        shadow.reset()
        print("shadow counts and skeletons deleted")
        return 0
    target = config.config_dir() / "config.json"
    data = {}
    if target.is_file():
        data = json.loads(target.read_text(encoding="utf-8"))
    data["shell_shadow"] = arg.command == "shadow-on"
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.write("\n")
    print(f"shell_shadow = {data['shell_shadow']} in {target}")
    return 0


def status(cfg: dict) -> int:
    folder = config.data_dir()
    overlay = config.config_dir() / "config.json"
    if config.system_mode():
        print(
            f"configuration: {config.DEFAULT_CONFIG} + {config.SYSTEM_DIR / 'config.json'} (system settings, change them in the settings window)"
            f" + user overlay {overlay} (can only tighten; {'present' if overlay.is_file() else 'missing'})"
        )
    else:
        print(f"configuration: {config.DEFAULT_CONFIG} + {overlay} ({'present' if overlay.is_file() else 'missing — defaults'})")
    if system.any_installed():
        print("system install:")
        for c in system.checks():
            print(f"  {'ok' if c.ok else '!!'} {c.text['en']}")
    print(f"sensitive directories: {', '.join(config.sensitive_dirs(cfg))}")
    if p := cfg.get("project"):
        print("\n".join(_project_description(p)))
    print(f"Presidio, {engines.engine_description(cfg)}: {engines.presidio_health(cfg)}")
    o = cfg["ollama"]
    print(
        f"Ollama: {'enabled for ' + ', '.join(o['sources']) + ' — ' + engines.ollama_health(cfg) if o['enabled'] else 'disabled'}"
    )
    if (folder / "map.sqlite").exists():
        stat = PseudonymMap().stats()
        print("pseudonyms in the map: " + (", ".join(f"{k} {v}" for k, v in stat.items()) or "none"))
    else:
        print("pseudonym map: still empty")
    log_file = folder / "decisions.log"
    if log_file.exists():
        last = log_file.read_text(encoding="utf-8").splitlines()[-5:]
        print("last log entries (without content):")
        for w in last:
            print("  " + w)
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["mcp-wrap"]:  # stdio pass-through in front of an MCP server: its own argument syntax (after --)
        from piigate import mcp_wrap

        if argv[1:] == ["--check"]:  # a launcher checks this exact line (an older piigate would not print it)
            print("piigate mcp-wrap: available")
            return 0
        rest = argv[1:]
        return mcp_wrap.run(rest[1:] if rest[:1] == ["--"] else rest)
    p = argparse.ArgumentParser(prog="piigate", add_help=False, usage=HELP)
    p.add_argument("command", nargs="?", default="help")
    p.add_argument("file", nargs="?")
    p.add_argument("rest", nargs="*")
    p.add_argument("--rows", dest="rows", type=int)
    p.add_argument("--attachment", dest="attachment", type=int)
    p.add_argument("--number", dest="number", type=int)
    p.add_argument("--source", dest="source", default="files", choices=["mail", "files", "prod"])
    p.add_argument("-o")
    p.add_argument("--question", dest="question", default="")
    p.add_argument("--mail", dest="mail_query")
    p.add_argument("--mask-columns", dest="mask_columns", default="")
    p.add_argument("--skeletons", dest="skeletons", action="store_true")
    p.add_argument("--top", dest="top", type=int, default=30)
    p.add_argument("-h", "--help", action="store_true")
    arg = p.parse_args(argv)
    if arg.help or arg.command == "help":
        print(HELP)
        return 0
    if arg.command == "system":
        return system_cmd(arg)
    if arg.command == "settings":
        return settings_cmd(arg)
    if arg.rest:
        print(f"[piigate] unexpected argument: {arg.rest[0]!r} (piigate help)", file=sys.stderr)
        return 2
    try:
        cfg = config.load(os.getcwd())
        if arg.command not in ("status", "project", "shadow", "shadow-on", "shadow-off", "shadow-reset"):
            project.require_valid(cfg)
        if arg.command == "show":
            if not arg.file:
                raise FilterError("give a file: piigate show FILE")
            path = Path(config.expand_tilde(arg.file))
            if arg.number is not None:  # a file from `piigate list` (names are masked, hence by number)
                path = files.file_from_list(path, arg.number, cfg)
            print(
                files.describe_file(path, cfg, source=arg.source, rows=arg.rows, attachment=arg.attachment), end=""
            )
        elif arg.command == "list":
            print(files.file_list(Path(config.expand_tilde(arg.file or ".")), cfg), end="")
        elif arg.command == "table":
            tables = table.from_text(table._decode(_input(arg.file, cfg)), "result")
            print(
                table.describe(tables, cfg, source="command output", sample_rows=arg.rows, safe_plain=True),
                end="",
            )
        elif arg.command == "text":
            result, counts = text.filter_text(text.without_unicode_escapes(table._decode(_input(arg.file, cfg))), cfg, source=arg.source)
            print(text.summary(counts))
            print(result, end="" if result.endswith("\n") else "\n")
        elif arg.command == "anonymize":
            path = _source_file(arg, cfg)
            mask = {k.strip() for k in arg.mask_columns.split(",") if k.strip()}
            result = anonymization.anonymize(path.name, path.read_bytes(), cfg, dest=arg.o, mask=mask)
            print(anonymization.report(result), end="")
        elif arg.command == "analyze":
            if arg.mail_query is not None:
                pseudonym_map = PseudonymMap()
                mail = analysis.fetch_mail(arg.mail_query, arg.number, cfg, pseudonym_map)
                if isinstance(mail, str):  # several messages — a list to choose from
                    print(mail, end="")
                    return 0
                name, data = mail
                print(analysis.analyze(name, data, cfg, question=arg.question, dest=arg.o, pseudonym_map=pseudonym_map), end="")
            else:
                path = _source_file(arg, cfg)
                print(analysis.analyze(path.name, path.read_bytes(), cfg, question=arg.question, dest=arg.o), end="")
        elif arg.command == "reverse":
            return reverse(arg, cfg)
        elif arg.command in ("shadow", "shadow-on", "shadow-off", "shadow-reset"):
            return shadow_cmd(arg, cfg)
        elif arg.command == "status":
            return status(cfg)
        elif arg.command == "project":
            return project_cmd(arg, cfg)
        else:
            raise FilterError(f"unknown command: {arg.command} (piigate help)")
    except FilterError as e:
        print(f"[piigate] denied: {e}", file=sys.stderr)
        return 3
    except FileNotFoundError:
        print("[piigate] denied: no such file", file=sys.stderr)
        return 3
    except Exception as e:  # noqa: BLE001 — a foreign exception message may quote data
        print(f"[piigate] denied: error {type(e).__name__} (details hidden — they may contain data)", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
