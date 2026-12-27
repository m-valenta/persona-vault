#!/usr/bin/env bash
# Desktop launcher (Linux): verifies the bootstrap against a pinned SHA-512
# and opens the verified copy in the default browser.
#
#   verify-open.sh <vault-bootstrap.html> <pinned-sha512-hex | file containing it>
#
# The pinned hash must come from your own build or another channel you trust,
# not from the same download as the HTML.
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <vault-bootstrap.html> <sha512-hex | hash-file>" >&2
    exit 2
fi

source_file=$1
pinned=$2
if [ -f "$pinned" ]; then
    pinned=$(awk 'NR==1 {print $1}' "$pinned")
fi
pinned=$(printf '%s' "$pinned" | tr 'A-F' 'a-f')
if ! printf '%s' "$pinned" | grep -Eq '^[0-9a-f]{128}$'; then
    echo "pinned hash is not 128 hex characters" >&2
    exit 2
fi

# Hash and open the same private copy, so the file cannot change in between.
workdir=$(mktemp -d)
chmod 700 "$workdir"
copy="$workdir/vault-bootstrap.html"
cp -- "$source_file" "$copy"
chmod 400 "$copy"

actual=$(sha512sum -- "$copy" | awk '{print $1}')
if [ "$actual" != "$pinned" ]; then
    rm -rf -- "$workdir"
    echo "INTEGRITY CHECK FAILED - not opening." >&2
    echo "  expected $pinned" >&2
    echo "  actual   $actual" >&2
    exit 1
fi

echo "SHA-512 OK. Opening $copy"
echo "The copy contains only the public client; delete $workdir when done."
xdg-open "$copy"
