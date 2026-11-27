"""AGX2 (G15/G16) corpus decode test.

Validates the generated AGX2 SLEIGH grammar against the Mesa oracle corpus
(Mesa's src/asahi/isa/test/cases.txt, 555 cases). For each case we
disassemble the leading instruction's bytes with the compiled AppleGPU G16
(and G15) language and assert its base mnemonic matches Mesa's reference.

Gate: >= 80% base-mnemonic match. Operand fidelity is not asserted.

Decode path: pyghidra's embedded JVM cannot allocate an executable code cache in
some sandboxed environments (SIGBUS in CodeHeap::allocate), so the primary,
portable path drives Ghidra's headless analyzer in a separate JVM process via
support/analyzeHeadless and the Agx2CorpusDecode.java postScript. If pyghidra
runs cleanly in your environment, tests/agx2_decode_harness.py offers the
in-process alternative.

Skips gracefully when GHIDRA_INSTALL_DIR is unset (existing-suite convention).

The corpus is MIT-licensed Mesa test data and is not part of this repository.
Set MESA_DIR to the root of a local Mesa checkout
(https://gitlab.freedesktop.org/mesa/mesa); the tests read
$MESA_DIR/src/asahi/isa/test/cases.txt and skip when MESA_DIR is unset or the
file is missing.
"""

import os
import re
import shutil
import subprocess
import tempfile

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(REPO_ROOT, "scripts")
_MESA_DIR = os.environ.get("MESA_DIR")
CORPUS = (
    os.path.join(_MESA_DIR, "src", "asahi", "isa", "test", "cases.txt")
    if _MESA_DIR
    else None
)


def _corpus():
    if not CORPUS or not os.path.isfile(CORPUS):
        pytest.skip(
            "Mesa AGX2 corpus not available; set MESA_DIR to a Mesa checkout "
            "containing src/asahi/isa/test/cases.txt"
        )
    return CORPUS


# The generated AGX2 grammar decodes the full Mesa oracle corpus exactly:
# G16 is verified at 555/555 (100%) base-mnemonic match. Gate at 100% so any
# regression in the generated constructors is caught. (G15 shares the AGX2
# grammar and is expected to match; it runs under the on-demand `slow` mark.)
PASS_THRESHOLD = 1.00


def _ghidra_dir():
    gid = os.environ.get("GHIDRA_INSTALL_DIR")
    if not gid or not os.path.isdir(gid):
        pytest.skip("GHIDRA_INSTALL_DIR not set or invalid")
    # This runs analyzeHeadless out of the install itself, so the AppleGPU
    # module has to be installed there. It usually is not -- the validation
    # harness deliberately installs into a private copy instead -- and the
    # test then failed with "no AGX2_RESULT line", which reads like a decode
    # regression and is not one. Missing module is a skip.
    if not os.path.isdir(os.path.join(gid, "Ghidra", "Processors", "AppleGPU")):
        pytest.skip(
            "no AppleGPU processor module in GHIDRA_INSTALL_DIR; install the "
            "extension there, or use the private-copy harness "
            "(scripts/validation/testenv.sh)"
        )
    return gid


def _run_headless(variant):
    """Run the corpus decode under Ghidra headless for the given language id.

    Returns (ok, total, misses) where misses is a list of (ref, got)."""
    corpus = _corpus()
    gid = _ghidra_dir()
    headless = os.path.join(gid, "support", "analyzeHeadless")
    if not os.path.exists(headless):
        pytest.skip("analyzeHeadless not found")

    proj = tempfile.mkdtemp(prefix="agx2_proj_")
    dummy = os.path.join(proj, "dummy.bin")
    with open(dummy, "wb") as f:
        f.write(b"\x00" * 64)

    cmd = [
        headless,
        proj,
        "agx2",
        "-import",
        dummy,
        "-processor",
        variant,
        "-scriptPath",
        SCRIPTS,
        "-postScript",
        "Agx2CorpusDecode.java",
        corpus,
        "-noanalysis",
        "-deleteProject",
    ]
    env = dict(os.environ, GHIDRA_INSTALL_DIR=gid)
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=600, env=env
        ).stdout
    finally:
        shutil.rmtree(proj, ignore_errors=True)

    m = re.search(r"AGX2_RESULT (\d+) (\d+)", out)
    if not m:
        raise AssertionError(
            "headless decode produced no AGX2_RESULT line; output tail:\n"
            + "\n".join(out.splitlines()[-30:])
        )
    ok, total = int(m.group(1)), int(m.group(2))
    misses = re.findall(r"AGX2_MISS (\S+) (\S+)", out)
    return ok, total, misses


def test_corpus_present():
    with open(_corpus()) as f:
        lines = [ln for ln in f.read().splitlines() if ln.strip()]
    assert len(lines) == 555, f"expected 555 corpus cases, got {len(lines)}"


# G15 and G16 share the generated AGX2 grammar (M3/A17 = G15, M4/A18 = G16);
# this host is an M4 Max (G16-class). The decode is heavy (a separate Ghidra
# headless JVM per variant), so the always-on test validates the host's G16
# variant. G15 is validated by an explicitly-requested slow test to avoid
# launching two multi-minute JVMs in the default run.
def test_corpus_base_mnemonic_g16():
    ok, total, misses = _run_headless("AppleGPU:LE:32:G16")
    rate = ok / total if total else 0.0
    assert total == 555, f"G16: decoded {total} cases, expected 555"
    assert rate >= PASS_THRESHOLD, (
        f"G16: base-mnemonic match {ok}/{total} = {rate:.1%} "
        f"< {PASS_THRESHOLD:.0%}. First misses: {misses[:15]}"
    )


@pytest.mark.slow
def test_corpus_base_mnemonic_g15():
    ok, total, misses = _run_headless("AppleGPU:LE:32:G15")
    rate = ok / total if total else 0.0
    assert total == 555, f"G15: decoded {total} cases, expected 555"
    assert rate >= PASS_THRESHOLD, (
        f"G15: base-mnemonic match {ok}/{total} = {rate:.1%} "
        f"< {PASS_THRESHOLD:.0%}. First misses: {misses[:15]}"
    )
