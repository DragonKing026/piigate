# shellcheck shell=bash
# piigate hook (SessionStart): ~/.local/bin/piigate → bin/piigate of the current plugin version. Started by
# hooks/link.sh (a POSIX trampoline). The plugin directory in the cache contains a version hash and changes on install and
# update, while a human needs `piigate` in a normal shell (piigate project approve, reversing pseudonyms). Only a symlink
# is (re)created: a regular file or directory at ~/.local/bin/piigate is never overwritten, and no other name in
# ~/.local/bin is touched. Errors do not interrupt the session. Only for an installed copy (…/plugins/cache/…, or the
# system copy /opt/piigate/<version>): a development checkout loaded with --plugin-dir (tests, e2e) must not repoint the
# user's command. In system mode the home directory comes from the passwd database, never from $HOME.
# `-p`: bash ignores BASH_ENV/ENV, SHELLOPTS and imported functions (the agent controls the hook's environment).
set -uo pipefail
unset CDPATH
src="${BASH_SOURCE[0]}"
[[ $src == */* ]] || src="./$src"
root="$(cd -- "${src%/*}/.." && pwd)"
real="$(cd -P -- "${src%/*}/.." && pwd -P)"
# System layout: /opt/piigate/<version>, stable name /opt/piigate/current; /opt may be a symlink (ostree), so the
# physical path of /opt/piigate counts too. PIIGATE_TEST_ETC (tests only) also accepts …/opt/piigate/<version> elsewhere.
sysetc=/etc/piigate
optdir=/opt/piigate
physopt="$(cd -P -- "$optdir" 2>/dev/null && pwd -P)"
system=
if [[ -e $sysetc/config.json || -L $sysetc/config.json ]] || [[ -d $sysetc && ! -x $sysetc ]]; then
    system=1  # the test of config.system_mode(), as in link.sh
fi
layout=
if [[ $real == "$optdir"/* ]]; then
    layout=system
elif [[ -n $physopt && $real == "$physopt"/* ]]; then
    layout=system
elif [[ -n ${PIIGATE_TEST_ETC:-} && $real == */opt/piigate/* ]]; then
    layout="test"
fi
home=$HOME
if [[ -n $system || $layout == system ]]; then
    PATH=/usr/bin:/bin  # the agent controls PATH; the home directory comes from the passwd database, not $HOME
    export PATH
    home=
    IFS=: read -r _ _ _ _ _ home _ < <(getent passwd "$(/usr/bin/id -u)")
    [[ -n $home ]] || exit 0
fi
if [[ -n $layout ]]; then
    prefix="${real%/*}"
    [[ $prefix == "$optdir" || $prefix == "$physopt" || $layout == test ]] || exit 0  # exactly /opt/piigate/<version>
    target="$prefix/current/bin/piigate"
    [[ $layout == system ]] && target="$optdir/current/bin/piigate"  # the stable name, also when /opt is a symlink
else
    [[ $root == */plugins/cache/* ]] || exit 0
    target="$root/bin/piigate"
fi
link="$home/.local/bin/piigate"
[[ -x $target && -d $home/.local/bin ]] || exit 0
[[ -e $link && ! -L $link ]] && exit 0
[[ $(readlink "$link" 2>/dev/null) == "$target" ]] || ln -sfn "$target" "$link" 2>/dev/null
exit 0
