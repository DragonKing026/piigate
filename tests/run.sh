#!/usr/bin/env bash
# piigate tests on synthetic data: the library, hooks and gate (test_filter.py) and the MCP server (test_mcp.py, uv).
# --db: also the test with a throwaway postgres:17-alpine container. Text tests need the Presidio container
# (PIIGATE_PRESIDIO_URL, default http://127.0.0.1:8719) — without it they are skipped. PIIGATE_TEST_OLLAMA=1 — also
# the test with a local model.
set -euo pipefail
[[ ${1:-} == --help || ${1:-} == -h ]] && { sed -n 2,6p "$0"; exit 0; }
# git in the tests must not read the user's or the system's git config (commit signing would block forever)
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ ${1:-} == --db ]] && export PIIGATE_TEST_DB=1
presidio="${PIIGATE_PRESIDIO_URL:-http://127.0.0.1:8719}"
if ! curl -sf -m 10 -L "$presidio/health" >/dev/null 2>&1; then
    echo "warning: Presidio does not answer at $presidio/health — text tests will be skipped (the first request after" \
        "a container start may take ~2 min; set PIIGATE_PRESIDIO_URL for another address)" >&2
fi
python3 -I "$dir/test_filter.py"
python3 -I "$dir/test_consent.py"
python3 -I "$dir/test_schema.py"  # settings schema vs config.json
python3 -I "$dir/test_system_config.py"  # system mode: /etc/piigate with a tighten-only user overlay
python3 -I "$dir/test_admin.py"  # piigate-admin, the root helper (temporary SYSTEM_DIR)
python3 -I "$dir/test_gui_model.py"  # settings window model (no gi)
python3 -I "$dir/test_gui_smoke.py"  # the window itself: skipped without gi or a display; never shown
python3 -I "$dir/test_system.py"  # installation checks (fake root tree) and the `status` section
python3 -I "$dir/test_properties.py"  # Hypothesis (tests/requirements.txt); skips itself when not installed
python3 -I "$dir/test_engine.py"  # unix socket, engine modes, pins of the container image
# Bash gate on the syntax tree (bundled shfmt) and the shadow mode; the real-shell matrix runs under a memory limit
python3 -I "$dir/test_shell.py"
python3 -I "$dir/test_shadow.py"
python3 -I "$dir/test_shadow_labels.py"  # every denial of both Bash gates has a label of its own, `other` is the net
# anonymous skeletons of the commands the gates judge differently; its property tests need hypothesis and are NOT optional:
# through uv with the pinned requirements, else the system python only when it has hypothesis, else an error
if command -v uv >/dev/null; then
    uv run --quiet --no-project --with-requirements "$dir/requirements.txt" python3 -I "$dir/test_shadow_skeleton.py"
elif python3 -c 'import hypothesis' 2>/dev/null; then
    python3 -I "$dir/test_shadow_skeleton.py"
else
    echo "error: test_shadow_skeleton.py needs hypothesis (install uv, or pip install --require-hashes -r tests/requirements.txt)" >&2
    exit 1
fi
(ulimit -v 4000000; exec timeout 600 python3 -I "$dir/test_shell_gate.py")  # ~3 min with the matrix; skips what lacks zsh
if command -v uv >/dev/null; then
    uv run --quiet --script "$dir/test_mcp.py"
else
    echo "warning: uv not found — MCP server tests skipped" >&2
fi
