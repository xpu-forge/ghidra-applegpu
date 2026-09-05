"""Does a real Metal Binary Archive disassemble after import?

WHY THIS EXISTS. Every decode figure in this repository -- 501/501 framed,
0 UNKNOWN, the whole of docs/VALIDATION.md 3.3.2 -- is measured by
scripts/validation/sweep_shaders.sh over shader bodies that were extracted
BEFOREHAND by tools/derive/agx_extract.py. None of it goes through
AppleGpuLoader. So the grammar could be perfect and the module still useless to
someone who opens an archive in Ghidra, and for a while it was: the loader
mapped the outer __TEXT,__compute section, which is a NESTED Mach-O, and Ghidra
disassembled the inner object's magic number as one UNKNOWN instruction and
stopped.

This closes that gap. It builds a real archive with the Metal toolchain, imports
it through the actual loader, and requires the instructions to come back.

Skips unless the whole chain is available: Metal toolchain, a private Ghidra
with the extension installed, and the GHIDRA_TEST_INSTALL pointing at it. That
is a lot of preconditions, which is why the bug survived -- but a test that
skips is still a test that fails when someone runs it with the environment set,
and the alternative was no coverage at all.
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "derive"))

shaderbuild = pytest.importorskip("shaderbuild")
corpus = pytest.importorskip("corpus")

# The shape under test: three loads, one fma, a store. Small enough that the
# expected disassembly can be written down.
SRC_EXPR = "a[idx]*b[idx] + c[idx]"
MIN_INSTRUCTIONS = 5


def _ghidra():
    gid = os.environ.get("GHIDRA_TEST_INSTALL")
    if not gid or not os.path.isdir(gid):
        pytest.skip("GHIDRA_TEST_INSTALL not set or invalid")
    if not os.path.isdir(os.path.join(gid, "Ghidra", "Extensions", "ghidra-applegpu")):
        pytest.skip(
            "the built extension is not installed in GHIDRA_TEST_INSTALL; "
            "unzip dist/*.zip into its Ghidra/Extensions/"
        )
    return gid


@pytest.fixture(scope="module")
def imported():
    gid = _ghidra()
    if not shaderbuild.toolchain_available():
        pytest.skip("Metal toolchain unavailable")
    with tempfile.TemporaryDirectory() as td:
        archive = Path(td) / "probe.bin"
        src = corpus.kernel("float", SRC_EXPR, nbuf=4)
        # build() returns the EXTRACTED text; here the archive itself is the
        # input under test, so it is rebuilt rather than taken from the cache.
        d = Path(td) / "b"
        d.mkdir()
        msl, air, lib = d / "s.metal", d / "s.air", d / "s.metallib"
        msl.write_text(src)
        for cmd in (
            ["xcrun", "-sdk", "macosx", "metal", "-c", str(msl), "-o", str(air)],
            ["xcrun", "-sdk", "macosx", "metallib", str(air), "-o", str(lib)],
            [
                "swift",
                str(ROOT / "scripts" / "generate_binary_archive.swift"),
                str(lib),
                str(archive),
            ],
        ):
            r = subprocess.run(cmd, capture_output=True, text=True)
            if r.returncode or (cmd[0] == "swift" and not archive.exists()):
                pytest.skip(f"could not build an archive: {r.stderr[:160]}")

        proj = Path(td) / "proj"
        proj.mkdir()
        r = subprocess.run(
            [
                os.path.join(gid, "support", "analyzeHeadless"),
                str(proj),
                "T",
                "-import",
                str(archive),
                "-scriptPath",
                str(ROOT / "scripts"),
                "-postScript",
                "AppleGpuLoaderCheck.java",
            ],
            capture_output=True,
            text=True,
            timeout=1800,
        )
        return r.stdout + r.stderr


def test_the_archive_imports(imported):
    assert "Import succeeded" in imported, imported[-2000:]


def test_the_loader_descends_into_the_nested_macho(imported):
    """The outer __TEXT,__compute is a container, not code."""
    assert "is a nested Mach-O; descending to __TEXT,__text" in imported, (
        "the loader did not descend; it is mapping the container again"
    )


def test_instructions_come_back(imported):
    m = re.search(r"DUMPCHECK instructions=(\d+)", imported)
    assert m, f"no DUMPCHECK line:\n{imported[-2000:]}"
    n = int(m.group(1))
    assert n >= MIN_INSTRUCTIONS, (
        f"only {n} instructions disassembled from a real archive. The grammar "
        "decodes these bytes; if this is 1 the loader is mapping the nested "
        "Mach-O header again."
    )


def test_no_unknown_at_the_entry_point(imported):
    """One UNKNOWN at the first address is the exact signature of the bug."""
    first = re.search(r"DUMPCHECK insn \S+\s+(\S+)", imported)
    assert first, f"no disassembled instruction:\n{imported[-2000:]}"
    assert first.group(1).upper() != "UNKNOWN", (
        "the first instruction is UNKNOWN, which is what mapping the container "
        "header looks like"
    )
