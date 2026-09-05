"""Does a real Metal Binary Archive disassemble after import?

WHY THIS EXISTS. Every decode figure in this repository -- 501/501 framed,
0 UNKNOWN, the whole of docs/VALIDATION.md 3.3.2 -- is measured by
scripts/validation/sweep_shaders.sh over shader bodies that
tools/derive/agx_extract.py extracted BEFOREHAND. None of it goes through
AppleGpuLoader. So the grammar could be perfect and the module still useless to
someone who opens an archive in Ghidra, and for a while it was: the loader
mapped the outer __TEXT,__compute section, which is a container holding nested
Mach-O objects, and Ghidra disassembled the first inner header as one UNKNOWN
instruction and stopped.

Skips unless the whole chain is available: the Metal toolchain, a private
Ghidra, and the built extension installed into it. That is a lot of
preconditions, which is why the bug survived -- but a test that skips is still a
test that fails when someone runs it with the environment set.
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

HDR = "#include <metal_stdlib>\nusing namespace metal;\n"
MIN_INSTRUCTIONS = 5


def _kernel(name, ty, expr):
    return (
        f"kernel void {name}(device {ty}* out [[buffer(0)]],\n"
        f"    const device {ty}* a [[buffer(1)]],\n"
        f"    const device {ty}* b [[buffer(2)]],\n"
        "    uint idx [[thread_position_in_grid]]) {\n"
        f"    out[idx] = {expr};\n"
        "}\n"
    )


ONE_SHADER = HDR + _kernel("k1", "float", "a[idx]*b[idx] + b[idx]")
THREE_SHADERS = (
    HDR
    + _kernel("k1", "float", "a[idx] + b[idx]")
    + _kernel("k2", "float", "a[idx] * b[idx]")
    + _kernel("k3", "int", "a[idx] & b[idx]")
)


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


def _import_source(src):
    """Build an archive from Metal source, import it, return the Ghidra log."""
    gid = _ghidra()
    if not shaderbuild.toolchain_available():
        pytest.skip("Metal toolchain unavailable")
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        msl, air, lib = d / "s.metal", d / "s.air", d / "s.metallib"
        archive = d / "probe.bin"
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
        proj = d / "proj"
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


@pytest.fixture(scope="module")
def one():
    return _import_source(ONE_SHADER)


@pytest.fixture(scope="module")
def three():
    return _import_source(THREE_SHADERS)


def test_the_archive_imports(one):
    assert "Import succeeded" in one, one[-2000:]


def test_the_loader_descends_into_the_nested_macho(one):
    """The outer __TEXT,__compute is a container, not code."""
    assert "nested Mach-O object(s); descending to __TEXT,__text" in one, (
        "the loader did not descend; it is mapping the container again"
    )


def test_instructions_come_back(one):
    m = re.search(r"DUMPCHECK instructions=(\d+)", one)
    assert m, f"no DUMPCHECK line:\n{one[-2000:]}"
    n = int(m.group(1))
    assert n >= MIN_INSTRUCTIONS, (
        f"only {n} instructions disassembled from a real archive. The grammar "
        "decodes these bytes; if this is 1 the loader is mapping a container "
        "header again."
    )


def test_no_unknown_at_the_entry_point(one):
    """One UNKNOWN at the first address is the exact signature of the bug."""
    first = re.search(r"DUMPCHECK insn \S+\s+(\S+)", one)
    assert first, f"no disassembled instruction:\n{one[-2000:]}"
    assert first.group(1).upper() != "UNKNOWN", (
        "the first instruction is UNKNOWN, which is what mapping a container "
        "header looks like"
    )


def test_a_multi_shader_archive_exposes_every_shader(three):
    """A real application's archive holds many pipelines, not one.

    They are concatenated as separate nested Mach-O objects inside the SAME
    outer __TEXT,__compute, and they are PADDED apart -- the segments of one
    end 0x658 in while the next header begins at 0x6a0 -- so a loader that
    steps by the extent the load commands describe lands in the padding, finds
    no magic, and reports one shader. Scanning is what makes this pass.
    """
    m = re.search(r"container of (\d+) nested Mach-O", three)
    assert m, f"no container line:\n{three[-3000:]}"
    assert int(m.group(1)) == 3, (
        f"{m.group(1)} nested objects found in a three-kernel archive"
    )
    blocks = re.findall(r"DUMPCHECK block (\S+)", three)
    assert len(blocks) == 3, f"expected one block per shader, got {blocks}"
    assert len(set(blocks)) == 3, f"block names collide: {blocks}"
    n = int(re.search(r"DUMPCHECK instructions=(\d+)", three).group(1))
    assert n >= 15, f"only {n} instructions across three shaders"
