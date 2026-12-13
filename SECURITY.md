# Security policy

piigate is a safety net that keeps personal data (PII/PHI) out of an AI agent's context. A way to get
protected data past it is a security issue, even when it looks like a "trick" rather than a bug.

## Reporting

**Do not open a public issue for a bypass.** Report it privately through
[GitHub Security Advisories](https://github.com/DragonKing026/piigate/security/advisories/new)
("Report a vulnerability").

Please include:

- the piigate version (`piigate status`) and Claude Code version (`claude --version`);
- the tool call or command that got through (gate bypass) or the output that leaked (filter miss);
- **synthetic data only** — never send real personal data, even redacted by hand.

You can expect an acknowledgement within 7 days. Fixes are released as a new tag; the advisory is
published after the release.

## Scope

In scope: gate bypasses (a tool call that reads a protected source without going through the filter),
filter misses for formats the README lists as supported, pseudonym map or key exposure, the
`reverse`/`project approve` human-confirmation checks.

Known limitations (see README, "Limitations") are not vulnerabilities: e.g. code that assembles a path at
run time, deliberate obfuscation of a command (environment variables that steer a program such as `LESSOPEN`
or `PATH`, transformed literals; the Bash gate stops accidental reads, and the output filter and the password on
`reverse`/`project approve` cover the rest), a file created or replaced in the same line and read through a pattern, code the shell evaluates in places the text does not show as code (array subscripts, glob qualifiers, `trap` bodies), programs that load configuration, a pager or modules from the working directory, nicknames, names written in lower case, data inside images. Reports that show a cheap way to
close one of them are still welcome as regular issues.

## System install: threat model and limits

The [system install](README.md#system-install) assumes an AI agent that runs under your Unix account and controls what
that account controls: files in your home directory, environment variables (also through the `env` block of
`~/.claude/settings.json`), symlinks and FIFOs, and it may race the hooks. It does not know the root password.

What is out of its reach there:

- the code (`/opt/piigate`) and with it the hook scripts. After `piigate system uninstall` only a root-owned stub stays
  there (hooks that exit 0, no MCP server, no config read) so that sessions opened earlier keep running; it protects
  nothing and does not switch system mode on (that is `/etc/piigate/config.json`). `/reload-plugins`, then
  `sudo rm -r /opt/piigate`;
- the settings (`/etc/piigate/config.json`) and the history of their changes;
- the project snapshots (`/etc/piigate/projekty`): the polkit action adds a project's filters without a password in an
  active local session — only additions, only for a project that you own — and removals need the password;
- whether the plugin is enabled: the managed entry forces it on. Checked at the trial install (1.1.5, 2026-12-12):
  `disableAllHooks` together with `"enabledPlugins": {"piigate@piigate": false}` — passed with `--settings`, in a
  project's `.claude/settings.local.json` or in your own `~/.claude/settings.json` — does not switch the hooks off, and
  neither do `--permission-mode bypassPermissions`, `--dangerously-skip-permissions` or the `PIIGATE_*` variables; the
  gate still stopped the probe in every case. `claude plugin disable` and `uninstall` are refused for a plugin that
  managed settings force on (checked with a test plugin installed the same way). `claude --bare` is still open (below).

Your `~/.config/piigate/config.json` can only tighten. Everything else piigate uses — the engine, the MCP server, the
pseudonym map, the consent grants and the verdict cache — stays on your account; see the limitations below.

Hardening you can rely on:

- in the installed copy the hooks (`hooks/run.sh`, `hooks/link.sh`) and the `piigate` command start as
  `#!/bin/bash -p`: the installer rewrites their first line (the repository keeps a `/bin/sh` start for the user
  install), and `piigate status` checks it. bash in privileged mode ignores `BASH_ENV`, `ENV`, `SHELLOPTS` and
  functions from the environment, so nothing from the environment runs before the script; the script then removes
  imported function names once more and runs `/bin/bash -p` with `PATH=/usr/bin:/bin` and `/usr/bin/python3 -I`
  (which ignores every `PYTHON*` variable); the hooks take `HOME` from the passwd entry of `id -u`, not from `$HOME` or
  `$EUID`;
- the managed entry sets `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`,
  `BASH_ENV`, `ENV`, `SHELLOPTS` and `BASHOPTS` to empty values. Checked at the trial install (1.1.5, 2026-12-12):
  with `PYTHONPATH`, `LD_LIBRARY_PATH` and `BASH_ENV` set in the `env` block of `--settings` (which ranks above your
  own `~/.claude/settings.json`), the Bash tool still saw them empty. This covers what Claude Code starts (hooks, tools,
  MCP servers); the `claude` process itself starts with whatever environment your shell gives it, and `LD_PRELOAD` from
  there is loaded before any script line runs — see "Your own session is in reach" below;
- the root helper checks its own code tree (owner, modes, no symlinks) before it runs; settings changes
  (`set`, `restore`, `project-approve`) refuse `pkexec`, and `project-add` runs only through `pkexec` and only for a
  project directory, `.claude` and `piigate.json` owned by the caller;
- configuration files are read bounded and without blocking (no FIFO or huge file can hang a hook).

Accepted limitations — these are not vulnerabilities:

- **The engine and piigate's MCP server run from your account, so a disturbed engine does not fail closed.** The MCP
  server is started as `uv run … server.py` (`.mcp.json`), and `uv` is looked up in `PATH`, which the managed entry does
  not pin: the agent can set `PATH` (also through the `env` block of `~/.claude/settings.json`), plant its own `uv`,
  poison `~/.cache/uv` or set `UV_*` variables. The engine, its socket and the pseudonym map are on your account too, so
  the agent can read or replace them. A replaced MCP server answers its tools however it likes; a replaced engine can
  answer "nothing found", and then mail results and the output of consented calls pass without pseudonyms. Only what
  the hooks themselves recognise is still masked: the PESEL, account and card sensors and the project patterns.
- **Decision state is on your account.** The consent grants (`~/.local/share/piigate/consents/…`) and the verdict cache
  (`~/.local/share/piigate/verdicts.json`) are files the agent's own processes can write, even though the gate denies
  tool calls that touch them. A forged grant allows that one call (its output is still filtered); a forged "clean"
  verdict lets the gate allow reading a file whose content was to be checked — the Read result still goes through the
  sensors. `"consent": false` in the system settings removes the consent path (the strict choice); see also "Consent
  instead of a denial" below — consent is not a security boundary.
- **`piigate system update` trusts the GitHub repository.** An agent with your `gh` token or SSH key could publish a
  tag and a matching `SHA256SUMS`. The password dialog shows only the version and the `sha256`: compare the `sha256` with
  the release page on another device, and check who made the tag.
- **Your own session is in reach.** Shell startup files, `~/.config/environment.d` and `systemctl --user
  set-environment` let the agent change the environment of the `claude` and the settings window that you start (the
  managed entry pins only the variables listed above). A tampered settings window can show a fake password dialog
  exactly when you expect one — right after you press "Save" — and take the password you type. The real password
  dialog is rootwhy and shows the exact `piigate-admin` command: read it before you type the password.
- **A nested `claude` started by the agent**, with its own environment or flags, still gets the managed settings, but
  anything outside Claude Code is outside piigate's control.
- **A fake password window.** The agent can draw a look-alike dialog. The real one is rootwhy and shows the exact command:
  read it before you type the password.
- **The first install runs `install/system.sh` from a checkout the agent could have edited.** Use a fresh clone of the
  release tag, check that `git status` is clean, and compare the `sha256` with the release page. Started without root,
  `system.sh` runs that same file of the checkout again as root (through `pkexec` or `sudo`), so between the clone and
  the password the agent could still change it. A wrapper that wants to avoid this downloads the release as root
  instead: fetch the tag's archive into a root-owned directory, check its `sha256`, run `install/system.sh` from that
  copy (the Narzędzia installer does so).
- **`claude --bare`:** to be verified at the trial install.
- **The history is world-readable.** The copies in `/etc/piigate/historia`, the journal there and the project journal
  (`projekty.jsonl`) are readable by every user, like `config.json` itself: do not put secrets in the configuration.

## Consent instead of a denial

Where the gate would deny an ordinary case it can ask the human (README, "Consent instead of a denial"). What this does
and does not give you:

- **Not a security boundary against a malicious agent.** An agent that deliberately works against you and can run shell
  as your user is not stopped by consent. In `auto` and `bypassPermissions` the password is what keeps the agent from
  consenting for itself; in the other modes the decision is Claude Code's permission prompt, which you answer. The consent
  store lives in the piigate data directory, which the gate treats as protected (a hard denial, never offered for
  consent), so the agent cannot write a grant through Bash, Read or Write; a process outside the gate can.
- **rootwhy is found through `PATH`.** The hook runs the first `rootwhy` it finds and uses it as the `sudo` askpass
  program. A user-writable directory early in `PATH` (e.g. `~/.local/bin`) holding a planted `rootwhy` would show its
  own window and receive the password you type. It cannot make `sudo` succeed without the right password (consent rests
  on `sudo`'s exit code, `/usr/bin/sudo` by absolute path), but it can steal the password. Keep `PATH` free of
  directories an agent can write to, or install rootwhy in a system path.
- **The wrapper's inner command reads the rest of the script as stdin.** A command that reads stdin (for example
  `read`) can turn later heredoc data lines into commands. Judge the whole inner text as commands.
- **`errexit` in the environment.** An exported `SHELLOPTS=errexit` (or `set -e` via `BASH_ENV`) can stop the wrapper
  before its `echo`; a failing command's output then goes unfiltered. This is an environment precondition: do not export
  errexit.
- **The outer `bash` is looked up in `PATH`.** A planted `bash` earlier in `PATH` could run instead. The `echo` still
  runs and the output is filtered, but what runs may differ from what was consented. This is malicious-agent
  territory, the same as the rootwhy note above.
- **The password check needs a password.** Before the window piigate runs `sudo -k -n /usr/bin/true`; if that succeeds
  (`NOPASSWD` in sudoers, or a sudo policy that needs no authentication) consent is denied — a password window would
  prove nothing. A user without sudo rights cannot pass the check either, so in `auto` and `bypassPermissions` such a user
  always gets the denial. The only program run as root is `/usr/bin/true`, which does nothing; `sudo` writes it, with the
  shown command as its argument, to the system journal / auth log. The same check applies to `piigate reverse` and
  `piigate project approve`: with `NOPASSWD` they are denied too.
- **A refusal cannot be laundered.** A question in the permission prompt is remembered as pending for that one call's
  `tool_use_id`; only the PostToolUse of the same call grants it. The same command text allowed by the gate in another
  directory does not promote it, and the remembered key includes the working directory. Without a `tool_use_id` in the
  hook input the plain denial stands.
- **Bash is asked about only in the wrapper form** `bash 2>&1 <<'PIIGATE'` / the command / `PIIGATE` /
  `echo "[exit $?]"` (one per line). The delimiter is quoted, so the command is data to the outer shell. A command
  with a line equal to `PIIGATE` (blanks around it included) is not the wrapper: it could end the heredoc and run the
  rest in the outer shell. The command must be plain text by the password window's rules. Text checks are enough: no
  parser is used. Without the wrapper a failed command's raw output would reach Claude through PostToolUseFailure,
  which a hook cannot replace. The gate judges the inner command on its own, and a hard denial of the whole line
  stays hard. The inner commands' stdin is the rest of the heredoc script. Background commands and any other extra
  Bash input are never asked.
  **Known gap:** a wrapped command killed by Claude Code's Bash time limit fails before the `echo`; what it printed so far
  reaches Claude unfiltered.
- **Only some tools can be consented.** Edit, Write, NotebookEdit and the other tools whose output the filter does not
  see are always denied, never asked.
- **Only the result is filtered.** Consent filters what returns to Claude. It does not limit what the allowed command does
  (files it writes, data it sends elsewhere) — read the command in the dialog.
