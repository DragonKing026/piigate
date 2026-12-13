#!/bin/bash
# piigate user install: the plugin from the GitHub marketplace into your own Claude Code, no root. Usage:
#   install/user.sh            add the marketplace and install (or update) the plugin piigate@piigate, user scope
#   install/user.sh --check    only report what is there and what is missing; exit 1 when something is missing
# With system mode installed (/etc/piigate/config.json) it changes nothing: that mode forces the root-owned copy, and a
# user install next to it would only add a copy the agent can edit. System mode has its own installer: install/system.sh.
# Missing system packages (python3, ripgrep, poppler, uv where the distribution packages it) it installs like
# install/system.sh: through the package manager as root, asking for the password itself (polkit dialog, else sudo).
# The only difference between the two installers is where piigate goes: here into your own Claude Code.
set -euo pipefail

usage() { sed -n 2,7p "$0" | sed 's/^# \{0,1\}//'; }
check=0
case ${1:-} in
    "") ;;
    --check) check=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { usage >&2; exit 2; }

ok() { printf '  ok       %s\n' "$*"; }
missing() { printf '  missing  %s\n' "$*"; gaps=$((gaps + 1)); }
done_() { printf '  done     %s\n' "$*"; }
gaps=0

if [[ -e /etc/piigate/config.json ]]; then
    version=$(readlink /opt/piigate/current 2>/dev/null || true)
    ok "system mode is installed (/opt/piigate${version:+, version $version}) — the user install is not used;" \
        "update with: piigate system update <version> <sha256>"
    exit 0
fi

# The system packages per package manager, first found wins (the order and the lists of RUNTIME_PACKAGES in
# lib/piigate/system.py, plus python3; a test keeps them equal): binary|options|packages
MANAGERS=(
    "/usr/bin/apt-get|install -y --no-install-recommends|python3 ripgrep poppler-utils"
    "/usr/bin/dnf|install -y|python3 ripgrep poppler-utils uv"
    "/usr/bin/pacman|-S --needed --noconfirm|python ripgrep poppler uv"
    "/usr/bin/zypper|--non-interactive install|python3 ripgrep poppler-tools"
)
UV_HELP="uv is not packaged here — install it for your user: https://docs.astral.sh/uv/getting-started/installation/"

check_tools() {
    gaps=0 lacking=()
    for c in claude python3 uv rg pdftotext; do
        if command -v "$c" >/dev/null 2>&1; then ok "$c"; else missing "$c"; lacking+=("$c"); fi
    done
    if command -v python3 >/dev/null 2>&1; then
        pyver=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
        if ! python3 -c 'import sys; sys.exit(sys.version_info[:2] < (3, 11))'; then
            missing "python3 3.11 or newer (found $pyver)"
        elif ! python3 -c 'import sys; sys.exit(sys.version_info[:2] > (3, 14))'; then
            printf '  note     python3 %s is newer than the tested 3.11–3.14\n' "$pyver"
        fi
    fi
}

# runs the package manager as root: directly, else through the polkit dialog (with a display), else sudo
as_root() {
    if [[ ${EUID} -eq 0 ]]; then "$@"; return; fi
    if [[ -n ${WAYLAND_DISPLAY:-}${DISPLAY:-} && -x /usr/bin/pkexec ]]; then
        local rc=0
        /usr/bin/pkexec "$@" || rc=$?
        [[ $rc -ne 126 ]] || { echo "piigate user: cancelled in the password dialog" >&2; return 126; }
        [[ $rc -eq 127 ]] || return "$rc"
        echo "piigate user: the password dialog is not available — asking through sudo in the terminal" >&2
    fi
    /usr/bin/sudo -- "$@"
}

install_packages() {
    local entry binary options packages
    for entry in "${MANAGERS[@]}"; do
        IFS='|' read -r binary options packages <<<"$entry"
        [[ -x $binary ]] || continue
        # shellcheck disable=SC2086  # options and packages are fixed word lists above
        set -- /usr/bin/env PATH=/usr/bin:/bin LC_ALL=C DEBIAN_FRONTEND=noninteractive "$binary" $options $packages
        echo "  installing the system packages (password needed): ${binary##*/} $options $packages"
        as_root "$@" || { echo "  ${binary##*/} failed — install the packages by hand: $packages" >&2; return 1; }
        return 0
    done
    echo "  no known package manager (apt-get, dnf, pacman, zypper) — install python3 (3.11–3.14), ripgrep," \
        "poppler (pdftotext) and uv yourself" >&2
    return 1
}

if [[ $check -eq 1 ]]; then echo "piigate — user install (check only)"; else echo "piigate — user install"; fi
check_tools
if [[ $gaps -gt 0 && $check -eq 0 ]]; then
    needs_packages=0
    for c in "${lacking[@]}"; do [[ $c == claude ]] || needs_packages=1; done
    if [[ $needs_packages -eq 1 ]] && install_packages; then
        echo "after installing:"
        check_tools
    fi
fi
if [[ $gaps -gt 0 ]]; then
    for c in "${lacking[@]}"; do [[ $c != uv ]] || echo "  $UV_HELP"; done
    command -v claude >/dev/null 2>&1 || echo "  Claude Code: https://claude.com/claude-code"
    [[ $check -eq 1 ]] && { echo "  install/user.sh without --check installs the missing system packages"; exit 1; }
    command -v claude >/dev/null 2>&1 || exit 1  # without claude nothing below can run
fi

# what Claude Code already has (python3 reads the JSON: jq is not a requirement)
marketplace=$(claude plugin marketplace list --json 2>/dev/null | python3 -c '
import json, sys
try: d = json.load(sys.stdin)
except ValueError: sys.exit(0)
items = d if isinstance(d, list) else d.get("marketplaces") or []
print("yes" if any(isinstance(m, dict) and m.get("name") == "piigate" for m in items) else "")' 2>/dev/null || true)
plugin=$(python3 -c '
import json, os, sys
p = os.path.join(os.environ.get("CLAUDE_CONFIG_DIR") or os.path.expanduser("~/.claude"), "plugins", "installed_plugins.json")
try: d = json.load(open(p))
except (OSError, ValueError): sys.exit(0)
e = (d.get("plugins") or {}).get("piigate@piigate") or []
e = e if isinstance(e, list) else [e]
print(next((x.get("version") or "?" for x in e if isinstance(x, dict) and x.get("scope") == "user"), ""))' 2>/dev/null || true)

if [[ $check -eq 1 ]]; then
    if [[ -n $marketplace ]]; then ok "marketplace piigate"; else missing "marketplace piigate"; fi
    if [[ -n $plugin ]]; then ok "plugin piigate@piigate (user scope, $plugin)"; else missing "plugin piigate@piigate (user scope)"; fi
    [[ $gaps -eq 0 ]] || exit 1
    exit 0
fi

if [[ -n $marketplace ]]; then
    claude plugin marketplace update piigate >/dev/null && done_ "marketplace piigate updated"
else
    claude plugin marketplace add DragonKing026/piigate >/dev/null && done_ "marketplace piigate added"
fi
if [[ -n $plugin ]]; then
    claude plugin update piigate@piigate --scope user >/dev/null && done_ "plugin piigate@piigate updated (was $plugin)"
else
    claude plugin install piigate@piigate --scope user >/dev/null && done_ "plugin piigate@piigate installed (user scope)"
fi
echo "Start a new Claude Code session: piigate links its command to ~/.local/bin/piigate and installs its Python packages."
[[ $gaps -eq 0 ]] || exit 1
