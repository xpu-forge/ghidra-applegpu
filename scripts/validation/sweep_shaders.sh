#!/bin/bash
# Linear-sweep the real M4-class shader bodies with one AppleGPU variant.
#   $1 = language source dir (with .slaspec/.sinc, optionally a built .sla)
#   $2 = variant   $3 = out file
#
# Environment, and how to get it (scripts/validation/testenv.sh does the work):
#   GHIDRA_INSTALL_DIR   a Ghidra install, used to rebuild a stale .sla
#   GHIDRA_TEST_INSTALL  a PRIVATE copy of one; the module is installed into it
#   REPO                 this checkout (defaults to the one this script is in)
#   WORKDIR              scratch (default /tmp/applegpu-validation)
#
#   cp -a "$GHIDRA_INSTALL_DIR" /tmp/ghidra-test
#   export GHIDRA_TEST_INSTALL=/tmp/ghidra-test
#   scripts/validation/sweep_shaders.sh data/languages G13 sweep_g13.txt
#
# The output is one "INSN <off> <hex> <text>" line per step of the sweep,
# prefixed with the shader name, then a "SWEEP" summary line per shader.
# tools/derive/grammar_agreement.py turns that into the categorised breakdown.
set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/testenv.sh"

SRC="${1:?usage: sweep_shaders.sh <langdir> <VARIANT> <out>}"
VAR="${2:?usage: sweep_shaders.sh <langdir> <VARIANT> <out>}"
OUT="${3:?usage: sweep_shaders.sh <langdir> <VARIANT> <out>}"

ensure_module
take_lock
install_grammar "$SRC" "$VAR"
ensure_m4text

shopt -s nullglob
TEXTS=("$WORKDIR"/m4text/*.text)
shopt -u nullglob
[ "${#TEXTS[@]}" -gt 0 ] || die "no shader bodies in $WORKDIR/m4text"

: > "$OUT"
fails=0
for f in "${TEXTS[@]}"; do
  stem="$(basename "$f" .text)"
  rm -rf "$WORKDIR/proj"; mkdir -p "$WORKDIR/proj"
  # 0x40 is where the symbol table puts _agc.main; bytes below it are the
  # separate _agc.main.constant_program plus alignment padding.
  #
  # A headless run that dies -- an unloadable language, a JVM error -- used to
  # contribute nothing and be indistinguishable from a shader that decoded to
  # nothing, so the summary below silently described a subset of the corpus.
  # Each shader is now required to emit its SWEEP line.
  if ! "$GHIDRA_TEST_INSTALL/support/analyzeHeadless" "$WORKDIR/proj" p \
        -import "$f" \
        -processor "AppleGPU:LE:32:$VAR" \
        -scriptPath "$REPO/scripts" \
        -postScript DumpRange.java 40 -noanalysis -deleteProject \
        > "$WORKDIR/headless.log" 2>&1; then
    echo "harness: analyzeHeadless failed on $stem" >&2
    grep -iE "ERROR|Exception" "$WORKDIR/headless.log" | head -3 >&2
    fails=$((fails + 1))
    continue
  fi
  sed -n 's/^INFO  DumpRange.java> \(.*\) (GhidraScript)  *$/\1/p' \
    "$WORKDIR/headless.log" | sed "s|^|$stem\t|" >> "$OUT"
  if ! grep -q "^$stem	SWEEP " "$OUT"; then
    echo "harness: no SWEEP line for $stem" >&2
    fails=$((fails + 1))
  fi
done

got="$(grep -c '	SWEEP ' "$OUT" || true)"
if [ "$fails" -ne 0 ] || [ "$got" -ne "${#TEXTS[@]}" ]; then
  echo "harness: $got/${#TEXTS[@]} shaders swept; results are incomplete" >&2
  exit 1
fi

awk -F'\t' '$2 ~ /^SWEEP/ {split($2,a," "); d+=a[2]; u+=a[3]; b+=a[4]}
END {
  if (d + u == 0) { print "no instructions swept" > "/dev/stderr"; exit 1 }
  # This is a rate over sweep STEPS, not over bytes: an UNKNOWN consumes two
  # bytes and a decoded instruction up to sixteen, so the byte-level figure is
  # much lower. It used to be printed as "unknown_rate" beside a byte count,
  # which read as a byte rate and is not one.
  printf "decoded=%d unknown=%d bytes=%d unknown_item_rate=%.1f%%\n",
         d, u, b, 100 * u / (d + u)
}' "$OUT"
