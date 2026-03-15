#!/bin/bash
# Dump one AppleGPU variant's decode of the oracle corpus.
#   $1 = directory holding the .slaspec/.sinc sources and the built .sla
#   $2 = variant (G13|G14|G15|G16)
#   $3 = output file
set -u
GA=${GHIDRA_TEST_INSTALL:?set GHIDRA_TEST_INSTALL to a private copy of Ghidra}
P=$GA/Ghidra/Processors/AppleGPU/data/languages
W=${WORKDIR:-/tmp/applegpu-validation}
CORPUS=${MESA_CASES:-tests/corpus/agx2_cases.txt}
SRC="$1"; VAR="$2"; OUT="$3"
rm -f "$P"/*.sinc "$P"/*.slaspec "$P"/*.sla
cp "$SRC"/*.sinc "$SRC"/*.slaspec "$SRC"/*.sla "$P"/ 2>/dev/null
cp ${REPO:-.}/data/languages/applegpu.pspec \
   ${REPO:-.}/data/languages/applegpu.cspec \
   ${REPO:-.}/data/languages/applegpu.opinion "$P"/
# Expose only the variant under test, so Ghidra does not try to on-demand
# compile the others while we are measuring this one.
python3 - "$P/applegpu.ldefs" "$VAR" <<'PY'
import re, sys
src = open('${REPO:-.}/data/languages/applegpu.ldefs').read()
blocks = re.findall(r'  <language .*?</language>\n', src, re.S)
keep = [b for b in blocks if 'variant="%s"' % sys.argv[2] in b]
open(sys.argv[1], 'w').write(src[:src.index(blocks[0])] + ''.join(keep) + '\n</language_definitions>\n')
PY
touch "$P"/*.sla
rm -rf "$W/proj"; mkdir -p "$W/proj"
"$GA/support/analyzeHeadless" "$W/proj" p -import "$W/dummy.bin" \
  -processor "AppleGPU:LE:32:$VAR" \
  -scriptPath ${REPO:-.}/scripts \
  -postScript CorpusDumpFull.java "$CORPUS" -noanalysis -deleteProject \
  > "$OUT.raw" 2>&1
sed -n 's/^INFO  CorpusDumpFull.java> \(CASE .*\) (GhidraScript)  *$/\1/p' "$OUT.raw" > "$OUT"
echo "$(wc -l < "$OUT") cases dumped -> $OUT"
