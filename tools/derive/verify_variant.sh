#!/usr/bin/env bash
# Verify a proposed agx_decode.py against every metric at once, without
# touching the working tree.
#
#   tools/derive/verify_variant.sh /tmp/agx_class4/agx_decode.py
#
# A variant is acceptable only if it raises the real-binary score while the
# self-compiled corpus holds at 534/534 and audit reports no contradictions.
# `framed` alone is cheatable -- a permissive length rule tiles almost
# anything -- so all four numbers are printed together and judged together.
set -u
VARIANT="${1:?usage: verify_variant.sh /path/to/agx_decode.py}"
[ -f "$VARIANT" ] || { echo "no such file: $VARIANT" >&2; exit 2; }

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/tools/derive" "$WORK/test"
cp "$REPO"/tools/derive/*.py "$WORK/tools/derive/"
cp "$VARIANT" "$WORK/tools/derive/agx_decode.py"
ln -s "$REPO/test/kernels" "$WORK/test/kernels"

echo "=== variant: $VARIANT"
echo "--- real binaries (the scoreboard) ---"
( cd "$WORK" && python3 tools/derive/realcov.py 2>&1 | grep -E "fully framed|and consistent|bytes framed|sources valid" )
echo "--- self-compiled corpus (must not regress from 534/534) ---"
( cd "$WORK" && python3 tools/derive/coverage.py 2>&1 | head -2 )
echo "--- audit (must be 0 contradictions) ---"
( cd "$WORK" && python3 tools/derive/audit.py 2>&1 | tail -3 )
echo "--- ruff ---"
python3 -m ruff check "$VARIANT" 2>&1 | tail -1
