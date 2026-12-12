#!/bin/sh
# piigate hook: gate (PreToolUse) | filter (PostToolUse) — a POSIX trampoline to hooks/run.bash, which does the work.
# /bin/sh exists on every system, /bin/bash does not (NixOS, Guix; 1.0.27 started with `#!/usr/bin/env bash`):
# - system mode (the test of config.system_mode(): /etc/piigate/config.json exists or is a symlink, or /etc/piigate cannot
#   be searched) → /bin/bash -p with PATH=/usr/bin:/bin: nothing is looked up in the agent's PATH;
# - user mode → `bash` from PATH, as in 1.0.27, with -p (no BASH_ENV, SHELLOPTS or imported functions in the script).
# A /bin/sh that is bash imports functions from the environment (BASH_FUNC_*), even in POSIX mode: every name used below is
# unset first (`unset` is a special builtin, a function cannot shadow it). An exported SHELLOPTS would act here before -p
# does: the system install pins it empty (SECURITY.md). Deny by default: when bash or run.bash cannot be started, the gate
# denies and the filter hides the output — the same answers as run.bash.
unset -f '[' test command cd pwd cat head grep sed printf 2>/dev/null
unset CDPATH
mode="${1:-}"
sysetc=/etc/piigate
optdir=/opt/piigate
src=$0
case $src in */*) ;; *) src="./$src" ;; esac
dir="${src%/*}"
system=
if [ -e "$sysetc/config.json" ] || [ -L "$sysetc/config.json" ] || { [ -d "$sysetc" ] && ! [ -x "$sysetc" ]; }; then
    system=1
elif [ -n "${PIIGATE_TEST_ETC:-}" ] && [ -f "$PIIGATE_TEST_ETC/config.json" ]; then
    # tests only: it may ADD system mode, never for the installed copy (run.bash applies the same rule)
    system=1
    root="$(cd -P -- "$dir/.." && pwd -P)" || root=
    physopt="$(cd -P -- "$optdir" 2>/dev/null && pwd -P)" || physopt=
    case $root in "$optdir"/*) system= ;; esac
    if [ -n "$physopt" ]; then
        case $root in "$physopt"/*) system= ;; esac
    fi
fi
if [ -n "$system" ]; then
    PATH=/usr/bin:/bin
    export PATH
    if [ -x /bin/bash ] && [ -r "$dir/run.bash" ]; then
        exec /bin/bash -p "$dir/run.bash" "$@"
    fi
elif command -v bash >/dev/null 2>&1 && [ -r "$dir/run.bash" ]; then
    exec bash -p "$dir/run.bash" "$@"
fi
input="$(cat)"
message='[piigate] Output hidden — the filter failed to start or timed out (deny by default). The original was NOT shown. Diagnosis: piigate status.'
if [ "$mode" = gate ]; then
    printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"%s"}}\n' \
        "piigate: the gate failed to start or timed out — call blocked (deny by default). Diagnosis: piigate status."
    exit 0
fi
tool="$(printf '%s' "$input" | head -c 8192 | grep -o '"tool_name" *: *"[^"]*"' | head -1 | sed 's/.*"\([^"]*\)"$/\1/')"
case $tool in
    Bash) output='{"stdout":"'"$message"'","stderr":"","interrupted":false,"isImage":false,"noOutputExpected":false}' ;;
    Read) output='{"type":"text","file":{"filePath":"","content":"'"$message"'","numLines":1,"startLine":1,"totalLines":1}}' ;;
    Grep) output='{"mode":"content","numFiles":0,"filenames":[],"content":"'"$message"'","numLines":1,"totalLines":1}' ;;
    *)    output='[{"type":"text","text":"'"$message"'"}]' ;;
esac
printf '{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":%s}}\n' "$output"
exit 0
