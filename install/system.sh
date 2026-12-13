#!/bin/bash -p
# piigate system mode: install | update | uninstall (root). Usage:
#   install <version> <sha256-of-the-release-tarball> [<rootwhy-version>] [--documents <dir>]
#     (rootwhy is fetched when missing: the optional <rootwhy-version> overrides the installer's default release;
#     the libraries of the settings window — GTK 4, libadwaita, python3-gi — are installed through the system package manager)
#   update <version> <sha256>        uninstall
# Started without root it asks for the password itself (polkit dialog, else sudo in the terminal).
# Run `install` from a fresh clone of the release tag (SECURITY.md): this short script is the only code from the checkout
# that root executes. It downloads the tag's tarball into a root-owned private directory, checks it against the sha256
# given on the command line (the password dialog shows it) and only then runs the Python of THAT copy, never the checkout's.
# `update` and `uninstall` run from the installed, root-owned /opt/piigate/current.
set -euo pipefail
PATH=/usr/bin:/bin
export PATH LC_ALL=C
umask 022
if [[ ${EUID} -ne 0 ]]; then
    # Started without root: ask for the password in the system dialog (polkit, pkexec) when there is a screen, else
    # sudo in the terminal. Both run this same file as root again; pkexec clears the environment (the installer finds
    # the user through PKEXEC_UID, as through SUDO_UID after sudo). 126 = the dialog was dismissed.
    case ${1:-} in
        install | update | uninstall) ;;  # a typo is reported before any password is asked
        *) echo "usage: system.sh install <version> <sha256> [<rootwhy-version>] [--documents <dir>] | update <version> <sha256> | uninstall" >&2; exit 2 ;;
    esac
    self=$(readlink -f -- "$0")
    if [[ -n ${WAYLAND_DISPLAY:-}${DISPLAY:-} && -x /usr/bin/pkexec ]]; then
        rc=0
        /usr/bin/pkexec "$self" "$@" || rc=$?
        [[ $rc -ne 126 ]] || { echo "piigate system: cancelled in the password dialog" >&2; exit 126; }
        [[ $rc -eq 127 ]] || exit "$rc"
        echo "piigate system: the system password dialog is not available — asking through sudo in the terminal" >&2
    fi
    exec /usr/bin/sudo -- "$self" "$@"
fi
usage() { echo "usage: system.sh install <version> <sha256> [<rootwhy-version>] [--documents <dir>] | update <version> <sha256> | uninstall" >&2; exit 2; }
command=${1:-}
case $command in
    uninstall)
        [[ $# -eq 1 ]] || usage
        installed=/opt/piigate/current
        # the code root is about to run must be root's alone: nothing in the tree a user can write, no symlinks
        if [[ -n "$(find -L /opt -maxdepth 0 \( ! -user root -o -perm /022 \) -print 2>/dev/null)" ]] ||
            [[ -n "$(find -P /opt/piigate -maxdepth 0 \( ! -type d -o ! -user root -o -perm /022 \) -print 2>/dev/null)" ]] ||
            [[ -n "$(find -P "$installed/" \( -type l -o ! -user root -o -perm /022 \) -print -quit 2>/dev/null)" ]]; then
            echo "piigate system: /opt/piigate is not trusted (not root's, or writable, or has symlinks) — not running it" >&2
            exit 1
        fi
        [[ -f $installed/lib/system_main.py ]] || {
            echo "piigate system: system mode is not installed (only the empty stub of an earlier uninstall is left: sudo rm -r /opt/piigate)" >&2
            exit 1
        }
        exec /usr/bin/python3 -I -B "$installed/lib/system_main.py" uninstall
        ;;
    install | update)
        shift
        args=()
        documents=
        while [[ $# -gt 0 ]]; do
            if [[ $1 == --documents ]]; then
                [[ $# -ge 2 && $command == install && -z $documents ]] || usage
                documents=$2
                shift 2
            else
                args+=("$1")
                shift
            fi
        done
        if [[ $command == install ]]; then [[ ${#args[@]} -eq 2 || ${#args[@]} -eq 3 ]] || usage; else [[ ${#args[@]} -eq 2 ]] || usage; fi
        version=${args[0]}
        sha=${args[1]}
        [[ $version =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] || { echo "piigate system: bad version" >&2; exit 2; }
        [[ $sha =~ ^[0-9a-f]{64}$ ]] || { echo "piigate system: the sha256 must be 64 lowercase hex digits" >&2; exit 2; }
        work="$(mktemp -d /var/tmp/piigate-system.XXXXXXXX)"
        trap 'rm -rf -- "$work"' EXIT
        chmod 0700 "$work"
        /usr/bin/curl --fail --silent --show-error --location --proto '=https' --max-filesize 67108864 \
            -o "$work/release.tar.gz" "https://github.com/DragonKing026/piigate/archive/refs/tags/v${version}.tar.gz"
        [[ "$(/usr/bin/sha256sum "$work/release.tar.gz" | cut -d' ' -f1)" == "$sha" ]] ||
            { echo "piigate system: sha256 mismatch — the downloaded release is not the one the command names; nothing installed" >&2; exit 1; }
        mkdir "$work/src"
        /usr/bin/tar -xzf "$work/release.tar.gz" -C "$work/src" --no-same-owner --no-same-permissions
        mapfile -t tops < <(find -P "$work/src" -mindepth 1 -maxdepth 1)
        [[ ${#tops[@]} -eq 1 && -d ${tops[0]} && ! -L ${tops[0]} ]] || { echo "piigate system: unexpected release layout" >&2; exit 1; }
        # no exec: the trap must remove the work directory afterwards
        extra=()
        [[ -z $documents ]] || extra=(--documents "$documents")
        /usr/bin/python3 -I -B "${tops[0]}/lib/system_main.py" --source "${tops[0]}" "${extra[@]}" "$command" "$version" "$sha" "${args[@]:2}"
        ;;
    *) usage ;;
esac
