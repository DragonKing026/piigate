# shellcheck shell=bash
# piigate — the command, started by bin/piigate (a POSIX trampoline). System mode (the test of config.system_mode()):
# like the hooks — PATH=/usr/bin:/bin, /usr/bin/python3 -I, and no loader or Python variables from the environment (the
# agent can reach the human's environment, SECURITY.md); user mode as in 1.0.27.
set -euo pipefail
sysetc=/etc/piigate
python=python3
if [[ -e $sysetc/config.json || -L $sysetc/config.json ]] || [[ -d $sysetc && ! -x $sysetc ]]; then
    PATH=/usr/bin:/bin
    export PATH
    unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT
    for name in "${!PYTHON@}"; do
        unset "$name"
    done
    python=/usr/bin/python3
fi
ROOT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
exec "$python" -I "$ROOT/lib/cli.py" "$@"
