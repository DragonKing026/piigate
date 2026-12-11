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
- **`NOPASSWD` in sudoers defeats the password.** With a rule that lets your user run `sudo` without a password,
  `sudo -A true` succeeds without any prompt: consent is then granted without a human. In that setup set
  `"consent": false`.
- **Only some tools can be consented.** Edit, Write, NotebookEdit and the other tools whose output the filter does not
  see are always denied, never asked.
- **Only the result is filtered.** Consent filters what returns to Claude. It does not limit what the allowed command does
  (files it writes, data it sends elsewhere) — read the command in the dialog.
