# shellcheck shell=bash
# piigate hook: gate (PreToolUse) | filter (PostToolUse). Started by hooks/run.sh (a POSIX trampoline): in system mode as
# `/bin/bash -p` with PATH=/usr/bin:/bin, in user mode as `bash -p` from PATH. Deny by default also when Python fails to
# start, crashes or times out — a PostToolUse hook without output would show the model the original (see the hooks
# documentation). `-p` (privileged mode): bash ignores BASH_ENV/ENV, SHELLOPTS and functions imported from the environment.
set -uo pipefail
unset CDPATH
mode="${1:-}"
src="${BASH_SOURCE[0]}"
[[ $src == */* ]] || src="./$src"
root="$(cd -P -- "${src%/*}/.." && pwd -P)"
# System mode: the test of config.system_mode() — /etc/piigate/config.json exists or is a symlink (even a dangling one),
# or /etc/piigate cannot be searched; run.sh decides the same way. PIIGATE_TEST_ETC (tests only) can only ADD system
# mode, for a copy that is not the installed system copy (not under /opt/piigate, nor under its physical path — /opt may
# be a symlink, as on ostree systems); it can never switch the real check off. The three locations below are variables,
# not environment.
sysetc=/etc/piigate
optdir=/opt/piigate
system=
if [[ -e $sysetc/config.json || -L $sysetc/config.json ]] || [[ -d $sysetc && ! -x $sysetc ]]; then
    system=1
elif [[ -n ${PIIGATE_TEST_ETC:-} && -f $PIIGATE_TEST_ETC/config.json ]]; then
    physopt="$(cd -P -- "$optdir" 2>/dev/null && pwd -P)"
    [[ $root == "$optdir"/* || (-n $physopt && $root == "$physopt"/*) ]] || system=1
fi
python=python3
timeout_bin=timeout
bad=
if [[ -n $system ]]; then
    # Only system tools: the agent controls PATH. A missing /usr/bin/python3 is not searched for — the call is denied.
    PATH=/usr/bin:/bin
    export PATH
    python=/usr/bin/python3
    timeout_bin=/usr/bin/timeout
    # hook.py reads $HOME (expanduser) and CLAUDE_PLUGIN_ROOT from the environment, which the agent can set: pass the
    # passwd home and the physical plugin root instead. No passwd entry -> deny by default.
    pwline="$(getent passwd "$(/usr/bin/id -u)")" || pwline=
    IFS=: read -r _ _ _ _ _ home _ <<<"$pwline"
    if [[ -n ${home:-} ]]; then
        export HOME="$home"
        export CLAUDE_PLUGIN_ROOT="$root"
    else
        bad=1
    fi
fi
input="$(cat)"
limit=170
[[ $mode == gate ]] && limit=140  # > the consent password window (120 s), < the PreToolUse timeout (150 s)
if [[ -z $bad ]] && output="$(printf '%s' "$input" | "$timeout_bin" "$limit" "$python" -I "$root/lib/hook.py" "$mode")"; then
    [[ -n $output ]] && printf '%s\n' "$output"
    exit 0
fi
message='[piigate] Output hidden — the filter failed to start or timed out (deny by default). The original was NOT shown. Diagnosis: piigate status.'
if [[ $mode == gate ]]; then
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
