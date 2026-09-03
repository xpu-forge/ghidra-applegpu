# Shared setup for the headless validation harnesses. Source, do not execute.
#
# Both sweep_shaders.sh and dump_corpus.sh install a grammar into a private
# Ghidra tree and run analyzeHeadless against it. Everything they need in
# common lives here, because the two copies of it had already drifted: the
# ${REPO} inside a quoted heredoc that never expanded was present in both, and
# fixed in one.
#
# What a caller has to provide:
#   GHIDRA_TEST_INSTALL   a PRIVATE copy of a Ghidra installation. The harness
#                         writes into its Processors tree, so pointing this at
#                         a shared install corrupts it for every other user.
#   WORKDIR               scratch, default /tmp/applegpu-validation
#   REPO                  this checkout; defaults to the checkout this script
#                         is in, so it no longer depends on the caller's cwd
#
# Everything else -- the AppleGPU processor module skeleton with its
# Module.manifest, the extracted __TEXT,__text bodies, a lock so two harness
# runs cannot silently overwrite each other's grammar -- is created here.

set -euo pipefail

REPO="${REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
WORKDIR="${WORKDIR:-/tmp/applegpu-validation}"

die() { echo "harness: $*" >&2; exit 2; }

# --- the private Ghidra tree -------------------------------------------------

# Ghidra will not load a processor module without a Module.manifest, and
# nothing in this repo used to create one -- the harness only worked for
# someone who had already made it by hand, which made every measurement
# unreproducible from a clean checkout.
ensure_module() {
  [ -n "${GHIDRA_TEST_INSTALL:-}" ] ||
    die "set GHIDRA_TEST_INSTALL to a PRIVATE copy of a Ghidra install"
  [ -d "$GHIDRA_TEST_INSTALL/Ghidra/Processors" ] ||
    die "GHIDRA_TEST_INSTALL=$GHIDRA_TEST_INSTALL is not a Ghidra install"
  if [ -n "${GHIDRA_INSTALL_DIR:-}" ] &&
     [ "$(cd "$GHIDRA_TEST_INSTALL" && pwd -P)" = \
       "$(cd "$GHIDRA_INSTALL_DIR" && pwd -P)" ]; then
    die "GHIDRA_TEST_INSTALL must not be GHIDRA_INSTALL_DIR: the harness
     overwrites the module's data/languages on every run"
  fi
  MODULE="$GHIDRA_TEST_INSTALL/Ghidra/Processors/AppleGPU"
  LANGDIR="$MODULE/data/languages"
  mkdir -p "$LANGDIR"
  if [ ! -f "$MODULE/Module.manifest" ]; then
    # Contents are irrelevant to language loading; presence is not.
    echo "MODULE FILE LICENSE: ../../../../licenses/Apache_License_2.0.txt" \
      > "$MODULE/Module.manifest"
    echo "harness: created $MODULE/Module.manifest" >&2
  fi
}

# Two harness runs share $LANGDIR and $WORKDIR/proj. Run them concurrently and
# the second rewrites the first's applegpu.ldefs mid-sweep; the loser drops
# the binaries it had not reached yet and still prints a tidy summary over the
# survivors. That happened, and the summary looked plausible.
take_lock() {
  LOCK="$GHIDRA_TEST_INSTALL/.applegpu-harness.lock"
  if ! mkdir "$LOCK" 2>/dev/null; then
    die "another harness run holds $LOCK; wait for it, or remove it if stale"
  fi
  trap 'rmdir "$LOCK" 2>/dev/null || true' EXIT
}

# --- the grammar under test --------------------------------------------------

# $1 = source dir holding .slaspec/.sinc (and optionally a prebuilt .sla)
# $2 = variant, e.g. G13
# Sets SLAFILE. Sources are staged into a temp dir and, if the .sla is missing
# or older than any source, rebuilt there -- never in the caller's tree.
install_grammar() {
  local src="$1" var="$2"
  [ -d "$src" ] || die "no such language source dir: $src"
  local ldefs="$REPO/data/languages/applegpu.ldefs"
  [ -f "$ldefs" ] || die "no ldefs at $ldefs (is REPO=$REPO right?)"

  SLAFILE="$(python3 - "$var" "$ldefs" <<'PY'
import re, sys
src = open(sys.argv[2]).read()
blocks = re.findall(r'  <language .*?</language>\n', src, re.S)
keep = [b for b in blocks if 'variant="%s"' % sys.argv[1] in b]
if not keep:
    sys.exit("no <language> with variant=%r in %s" % (sys.argv[1], sys.argv[2]))
m = re.search(r'slafile="([^"]+)"', keep[0])
print(m.group(1))
PY
)" || die "variant $var not found in $ldefs"

  local stage
  stage="$(mktemp -d)"
  cp "$src"/*.sinc "$src"/*.slaspec "$stage/"
  local spec="${SLAFILE%.sla}.slaspec"
  [ -f "$stage/$spec" ] || die "$src has no $spec for variant $var"
  local fresh=0
  if [ -f "$src/$SLAFILE" ]; then
    cp "$src/$SLAFILE" "$stage/"
    fresh=1
    local f
    for f in "$src"/*.sinc "$src"/*.slaspec; do
      if [ "$f" -nt "$src/$SLAFILE" ]; then fresh=0; fi
    done
  fi
  if [ "$fresh" -eq 0 ]; then
    # A stale .sla is the quietest way to mis-measure: the sweep runs, the
    # summary prints, and the numbers describe the previous grammar. The old
    # script's `touch *.sla` actively hid this by making every .sla look new.
    [ -n "${GHIDRA_INSTALL_DIR:-}" ] ||
      die "$SLAFILE is missing or older than its sources, and GHIDRA_INSTALL_DIR
     is unset so it cannot be rebuilt"
    echo "harness: rebuilding $SLAFILE from $spec" >&2
    local log="$stage/sleigh.log"
    # -l is not optional: without it the compiler accepts patterns it cannot
    # tell apart, picks a winner arbitrarily, and says nothing.
    if ! "$GHIDRA_INSTALL_DIR/support/sleigh" -l -e "$stage/$spec" > "$log" 2>&1
    then
      sed -n '$p;/ERROR/p' "$log" >&2
      die "sleigh failed on $spec (full log: $log)"
    fi
    if grep -q "cannot be distinguished" "$log"; then
      grep "cannot be distinguished" "$log" >&2
      die "$spec has indistinguishable patterns; the decode is arbitrary"
    fi
  fi

  rm -f "$LANGDIR"/*.sinc "$LANGDIR"/*.slaspec "$LANGDIR"/*.sla
  cp "$stage"/*.sinc "$stage"/*.slaspec "$stage/$SLAFILE" "$LANGDIR/"
  cp "$REPO/data/languages/applegpu.pspec" \
     "$REPO/data/languages/applegpu.cspec" \
     "$REPO/data/languages/applegpu.opinion" "$LANGDIR/"

  # Expose only the variant under test, so Ghidra does not try to on-demand
  # compile the others while we are measuring this one. The source path is an
  # argument: a ${REPO} written inside this quoted heredoc is never expanded,
  # and the read then fails outright.
  python3 - "$LANGDIR/applegpu.ldefs" "$var" "$ldefs" <<'PY'
import re, sys
src = open(sys.argv[3]).read()
blocks = re.findall(r'  <language .*?</language>\n', src, re.S)
keep = [b for b in blocks if 'variant="%s"' % sys.argv[2] in b]
if not keep:
    sys.exit("no <language> with variant=%r" % sys.argv[2])
open(sys.argv[1], 'w').write(
    src[: src.index(blocks[0])] + ''.join(keep) + '\n</language_definitions>\n'
)
PY
  # The .sla must look at least as new as the sources it was built from, or
  # Ghidra recompiles it on demand and measures something we did not stage.
  touch "$LANGDIR/$SLAFILE"
  rm -rf "$stage"
}

# --- the corpus --------------------------------------------------------------

# The sweep reads $WORKDIR/m4text/*.text, and nothing in the repo used to
# produce them, so the corpus existed only on the machine of whoever extracted
# it by hand. They are exactly __TEXT,__text of the checked-in Mach-O bodies.
ensure_m4text() {
  local out="$WORKDIR/m4text"
  mkdir -p "$out"
  python3 - "$REPO" "$out" <<'PY'
import sys
from pathlib import Path

repo, out = Path(sys.argv[1]), Path(sys.argv[2])
sys.path.insert(0, str(repo / "tools" / "derive"))
import realcov  # noqa: E402

n = 0
for src in sorted((repo / "test" / "kernels").glob("*_m4max.bin")):
    text = realcov.text_section(src)
    if text is None:
        sys.exit("no __TEXT,__text in %s" % src)
    dst = out / (src.stem + ".text")
    if not dst.exists() or dst.read_bytes() != text:
        dst.write_bytes(text)
    n += 1
if not n:
    sys.exit("no *_m4max.bin under %s/test/kernels" % repo)
print("harness: %d shader bodies in %s" % (n, out), file=sys.stderr)
PY
}

ensure_dummy() {
  # dump_corpus.sh lays the corpus cases out itself; the imported file is only
  # a container for the address space. Nothing in the repo created it, so the
  # script failed on a clean WORKDIR.
  [ -s "$WORKDIR/dummy.bin" ] ||
    { mkdir -p "$WORKDIR"; head -c 65536 /dev/zero > "$WORKDIR/dummy.bin"; }
}
