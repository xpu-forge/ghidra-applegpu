#!/bin/bash
# Dump one AppleGPU variant's decode of the oracle corpus.
#   $1 = directory holding the .slaspec/.sinc sources (optionally a built .sla)
#   $2 = variant (G13|G14|G15|G16)
#   $3 = output file
#
# Environment as for sweep_shaders.sh; see scripts/validation/testenv.sh.
set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/testenv.sh"

SRC="${1:?usage: dump_corpus.sh <langdir> <VARIANT> <out>}"
VAR="${2:?usage: dump_corpus.sh <langdir> <VARIANT> <out>}"
OUT="${3:?usage: dump_corpus.sh <langdir> <VARIANT> <out>}"
# The oracle corpus is Mesa's src/asahi/isa/test/cases.txt (MIT). It is not
# part of this repository: point MESA_CASES at the file, or MESA_DIR at the
# root of a Mesa checkout.
if [ -z "${MESA_CASES:-}" ]; then
  [ -n "${MESA_DIR:-}" ] ||
    die "set MESA_DIR to a Mesa checkout (or MESA_CASES to its src/asahi/isa/test/cases.txt)"
  MESA_CASES="$MESA_DIR/src/asahi/isa/test/cases.txt"
fi
CORPUS="$MESA_CASES"
[ -f "$CORPUS" ] || die "no corpus at $CORPUS"

ensure_module
take_lock
install_grammar "$SRC" "$VAR"
ensure_dummy

rm -rf "$WORKDIR/proj"; mkdir -p "$WORKDIR/proj"
if ! "$GHIDRA_TEST_INSTALL/support/analyzeHeadless" "$WORKDIR/proj" p \
      -import "$WORKDIR/dummy.bin" \
      -processor "AppleGPU:LE:32:$VAR" \
      -scriptPath "$REPO/scripts" \
      -postScript CorpusDumpFull.java "$CORPUS" -noanalysis -deleteProject \
      > "$OUT.raw" 2>&1; then
  grep -iE "ERROR|Exception" "$OUT.raw" | head -5 >&2
  die "analyzeHeadless failed; full log in $OUT.raw"
fi
sed -n 's/^INFO  CorpusDumpFull.java> \(CASE .*\) (GhidraScript)  *$/\1/p' \
  "$OUT.raw" > "$OUT"

want="$(grep -cve '^[[:space:]]*$' "$CORPUS")"
got="$(wc -l < "$OUT" | tr -d ' ')"
# An empty or short dump used to be reported as a success with a small number
# beside it. It is a failure: the comparison scripts downstream score only the
# cases present, so a truncated dump raises every rate they print.
[ "$got" -eq "$want" ] ||
  die "$got/$want cases dumped -> $OUT; see $OUT.raw"
echo "$got cases dumped -> $OUT"
