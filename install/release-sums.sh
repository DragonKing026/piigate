#!/bin/bash
# Release helper, run by .github/workflows/release.yml (or by hand) when a version is tagged: downloads the tag's source
# archive from GitHub, computes its sha256 and writes SHA256SUMS. It does NOT publish: it prints the command.
set -euo pipefail
usage() {
    cat <<'USAGE'
usage: install/release-sums.sh <version> [<output-dir>]

Downloads https://github.com/DragonKing026/piigate/archive/refs/tags/v<version>.tar.gz, computes its sha256 and writes
<output-dir>/SHA256SUMS (default: the current directory). This sha256 is what `install/system.sh install|update` checks.
Then prints the command that attaches the file to the release (publishing needs your decision, so it is not run):

    gh release upload v<version> SHA256SUMS
USAGE
}
case ${1:-} in
    -h | --help)
        usage
        exit 0
        ;;
esac
[[ $# -ge 1 && $# -le 2 ]] || {
    usage >&2
    exit 2
}
version=$1
outdir=${2:-.}
[[ $version =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] || {
    echo "release-sums: bad version: $version" >&2
    exit 2
}
[[ -d $outdir ]] || {
    echo "release-sums: not a directory: $outdir" >&2
    exit 2
}
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
name="v${version}.tar.gz"
curl --fail --silent --show-error --location --proto '=https' --max-filesize 67108864 \
    -o "$work/$name" "https://github.com/DragonKing026/piigate/archive/refs/tags/${name}"
sum="$(sha256sum "$work/$name" | cut -d' ' -f1)"
printf '%s  %s\n' "$sum" "$name" >"$outdir/SHA256SUMS"
echo "sha256 of $name: $sum"
echo "written: $outdir/SHA256SUMS"
echo "publish it (not run here):"
printf '    gh release upload v%s %q\n' "$version" "$outdir/SHA256SUMS"
