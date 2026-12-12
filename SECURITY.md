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

What is out of its reach there: the code (`/opt/piigate`), the hooks, the settings (`/etc/piigate/config.json`), whether
the plugin is enabled (Claude Code managed settings), and the project snapshots (the polkit action adds a project's
filters without a password in an active local session; removals need the password). Your `~/.config/piigate/config.json` can only tighten.

Hardening you can rely on:

- the hooks run with `PATH=/usr/bin:/bin` and `/usr/bin/python3 -I`; `HOME` comes from the passwd entry of `id -u`, not
  from `$HOME` or `$EUID`;
- the managed entry sets `LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`,
  `BASH_ENV` and `ENV` to empty values;
- the root helper checks its own code tree (owner, modes, no symlinks) before it runs; settings changes
  (`set`, `restore`, `project-approve`) refuse `pkexec`, and `project-add` runs only through `pkexec`;
- configuration files are read bounded and without blocking (no FIFO or huge file can hang a hook).

Accepted limitations — these are not vulnerabilities:

- **The pseudonym map, the engine and its socket stay on your account.** The agent can read or disturb them. A disturbed
  engine fails closed (text filtering refuses).
- **A nested `claude` started by the agent**, with its own environment or flags, still gets the managed settings, but
  anything outside Claude Code is outside piigate's control.
- **A fake password window.** The agent can draw a look-alike dialog. The real one is rootwhy and shows the exact command:
  read it before you type the password.
- **The first install runs `install/system.sh` from a checkout the agent could have edited.** Use a fresh clone of the
  release tag, check that `git status` is clean, and compare the `sha256` with the release page.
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
