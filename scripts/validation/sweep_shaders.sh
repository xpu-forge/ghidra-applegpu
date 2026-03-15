#!/bin/bash
# Linear-sweep the real M4-class shader bodies with one AppleGPU variant.
#   $1 = language source dir (with built .sla)   $2 = variant   $3 = out file
set -u
GA=${GHIDRA_TEST_INSTALL:?set GHIDRA_TEST_INSTALL to a private copy of Ghidra}
P=$GA/Ghidra/Processors/AppleGPU/data/languages
W=${WORKDIR:-/tmp/applegpu-validation}
SRC="$1"; VAR="$2"; OUT="$3"
rm -f "$P"/*.sinc "$P"/*.slaspec "$P"/*.sla
cp "$SRC"/*.sinc "$SRC"/*.slaspec "$SRC"/*.sla "$P"/ 2>/dev/null
cp ${REPO:-.}/data/languages/applegpu.pspec \
   ${REPO:-.}/data/languages/applegpu.cspec \
   ${REPO:-.}/data/languages/applegpu.opinion "$P"/
python3 - "$P/applegpu.ldefs" "$VAR" <<'PY'
import re, sys
src = open('${REPO:-.}/data/languages/applegpu.ldefs').read()
blocks = re.findall(r'  <language .*?</language>\n', src, re.S)
keep = [b for b in blocks if 'variant="%s"' % sys.argv[2] in b]
open(sys.argv[1], 'w').write(src[:src.index(blocks[0])] + ''.join(keep) + '\n</language_definitions>\n')
PY
touch "$P"/*.sla
: > "$OUT"
for f in "$W"/m4text/*.text; do
  rm -rf "$W/proj"; mkdir -p "$W/proj"
  # 0x40 is where the symbol table puts _agc.main; bytes below it are the
  # separate _agc.main.constant_program plus alignment padding.
  "$GA/support/analyzeHeadless" "$W/proj" p -import "$f" \
    -processor "AppleGPU:LE:32:$VAR" \
    -scriptPath ${REPO:-.}/scripts \
    -postScript DumpRange.java 40 -noanalysis -deleteProject 2>&1 \
  | sed -n 's/^INFO  DumpRange.java> \(.*\) (GhidraScript)  *$/\1/p' \
  | sed "s|^|$(basename "$f" .text)\t|" >> "$OUT"
done
awk -F'\t' '$2 ~ /^SWEEP/ {split($2,a," "); d+=a[2]; u+=a[3]; b+=a[4]} END {printf "decoded=%d unknown=%d bytes=%d unknown_rate=%.1f%%\n", d, u, b, 100*u/(d+u)}' "$OUT"
