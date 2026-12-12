#!/bin/sh
# piigate hook (SessionStart): a POSIX trampoline to hooks/link.bash, which keeps ~/.local/bin/piigate pointing at the
# current version. Why a trampoline and why every name is unset first: hooks/run.sh. System mode (the test of
# config.system_mode()) → /bin/bash -p with PATH=/usr/bin:/bin; user mode → `bash -p` from PATH. Nothing that fails
# here interrupts the session: an exec that fails just ends the hook, which only maintains a symlink. The installed system
# copy starts as `#!/bin/bash -p` (the installer rewrites the first line; see hooks/run.sh).
unset -f '[' test command bash 2>/dev/null
unset CDPATH
sysetc=/etc/piigate
src=$0
case $src in */*) ;; *) src="./$src" ;; esac
dir="${src%/*}"
if [ -e "$sysetc/config.json" ] || [ -L "$sysetc/config.json" ] || { [ -d "$sysetc" ] && ! [ -x "$sysetc" ]; }; then
    PATH=/usr/bin:/bin
    export PATH
    if [ -x /bin/bash ] && [ -r "$dir/link.bash" ]; then
        exec /bin/bash -p "$dir/link.bash" "$@"
    fi
elif command -v bash >/dev/null 2>&1 && [ -r "$dir/link.bash" ]; then
    exec bash -p "$dir/link.bash" "$@"
fi
exit 0
