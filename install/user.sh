#!/bin/bash
# piigate user install: the plugin from the GitHub marketplace into your own Claude Code, no root. Usage:
#   install/user.sh            add the marketplace and install (or update) the plugin piigate@piigate, user scope
#   install/user.sh --check    only report what is there and what is missing; exit 1 when something is missing
# With system mode installed (/etc/piigate/config.json) it changes nothing: that mode forces the root-owned copy, and a
# user install next to it would only add a copy the agent can edit. System mode has its own installer: install/system.sh.
# System packages (python3, ripgrep, poppler, uv) need root, so this script only checks them and names the command.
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

# the command that installs the missing system packages on this distribution
packages_hint() {
    local id=""
    # shellcheck source=/dev/null
    [[ -r /etc/os-release ]] && id=$(. /etc/os-release && echo " ${ID:-} ${ID_LIKE:-} ")
    case $id in
        *" fedora "*) echo "sudo dnf install python3 ripgrep poppler-utils uv" ;;
        *" debian "* | *" ubuntu "*) echo "sudo apt install python3 ripgrep poppler-utils (uv: https://docs.astral.sh/uv/)" ;;
        *" arch "*) echo "sudo pacman -S --needed python ripgrep poppler uv" ;;
        *" suse "* | *" opensuse "*) echo "sudo zypper install python3 ripgrep poppler-tools (uv: https://docs.astral.sh/uv/)" ;;
        *) echo "install python3 (3.11–3.14), ripgrep, poppler (pdftotext) and uv with your package manager" ;;
    esac
}

if [[ $check -eq 1 ]]; then echo "piigate — user install (check only)"; else echo "piigate — user install"; fi
for c in claude python3 uv rg pdftotext; do
    if command -v "$c" >/dev/null 2>&1; then ok "$c"; else missing "$c"; fi
done
if command -v python3 >/dev/null 2>&1; then
    pyver=$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')
    if ! python3 -c 'import sys; sys.exit(sys.version_info[:2] < (3, 11))'; then
        missing "python3 3.11 or newer (found $pyver)"
    elif ! python3 -c 'import sys; sys.exit(sys.version_info[:2] > (3, 14))'; then
        printf '  note     python3 %s is newer than the tested 3.11–3.14\n' "$pyver"
    fi
fi
if [[ $gaps -gt 0 ]]; then
    echo "  system packages: $(packages_hint)"
    command -v claude >/dev/null 2>&1 || echo "  Claude Code: https://claude.com/claude-code"
    [[ $check -eq 1 ]] && exit 1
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
