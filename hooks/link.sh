#!/bin/bash -p
# piigate hook (SessionStart): ~/.local/bin/piigate → bin/piigate of the current plugin version. The plugin directory in
# the cache contains a version hash and changes on install and update, while a human needs `piigate` in a normal shell
# (piigate project approve, reversing pseudonyms). Only a symlink is (re)created: a regular file or directory at
# ~/.local/bin/piigate is never overwritten, and no other name in ~/.local/bin is touched. Errors do not interrupt the
# session. Only for an installed copy (…/plugins/cache/…, or the system copy /opt/piigate/<version>): a development
# checkout loaded with --plugin-dir (tests, e2e) must not repoint the user's command.
# `-p`: bash ignores BASH_ENV/ENV, SHELLOPTS and imported functions (the agent controls the hook's environment).
set -uo pipefail
unset CDPATH
src="${BASH_SOURCE[0]}"
[[ $src == */* ]] || src="./$src"
root="$(cd -- "${src%/*}/.." && pwd)"
real="$(cd -P -- "${src%/*}/.." && pwd -P)"
# System layout: /opt/piigate/<version>, stable name /opt/piigate/current. PIIGATE_TEST_ETC (tests only) also accepts
# …/opt/piigate/<version> outside /opt, and is ignored for a real /opt/piigate copy.
layout=
if [[ $real == /opt/piigate/* ]]; then
    layout=system
elif [[ -n ${PIIGATE_TEST_ETC:-} && $real == */opt/piigate/* ]]; then
    layout="test"
fi
if [[ -n $layout && ${real#*/opt/piigate/} != */* ]]; then
    home=$HOME
    if [[ $layout == system ]]; then
        PATH=/usr/bin:/bin  # the agent controls PATH; the home directory comes from the passwd database, not $HOME
        export PATH
        home=
        IFS=: read -r _ _ _ _ _ home _ < <(getent passwd "$(id -u)")
        [[ -n $home ]] || exit 0
    fi
    target="${real%/*}/current/bin/piigate"
else
    [[ $root == */plugins/cache/* ]] || exit 0
    target="$root/bin/piigate"
    home=$HOME
fi
link="$home/.local/bin/piigate"
[[ -x $target && -d $home/.local/bin ]] || exit 0
[[ -e $link && ! -L $link ]] && exit 0
[[ $(readlink "$link" 2>/dev/null) == "$target" ]] || ln -sfn "$target" "$link" 2>/dev/null
exit 0
