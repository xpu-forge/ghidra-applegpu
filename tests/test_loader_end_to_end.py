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
    # Check the BINARY, not just the directory. A private Ghidra under /tmp
    # gets partially purged by the OS -- the Extensions/ tree survived while
    # support/analyzeHeadless did not -- and checking only the directory turned
    # that into ten FileNotFoundError tracebacks instead of a clean skip. A
    # guard should verify the thing it is about to run.
    headless = os.path.join(gid, "support", "analyzeHeadless")
    if not os.path.isfile(headless):
        pytest.skip(f"no analyzeHeadless at {headless}; the install is incomplete")
    if not os.path.isdir(os.path.join(gid, "Ghidra", "Extensions", "ghidra-applegpu")):
        pytest.skip(
            "the built extension is not installed in GHIDRA_TEST_INSTALL; "
            "unzip dist/*.zip into its Ghidra/Extensions/"
        )
    return gid


ARCHIVES = ROOT / "test" / "archives"


def _import(fixture, src=None):
    """Import a checked-in archive through the loader, return the Ghidra log.

    Prefers the fixture under test/archives/ so this runs with only Ghidra --
    no Metal toolchain, no GPU, which is what lets CI exercise the loader at
    all. Falls back to building one when the fixture is missing and the
    toolchain is present.
    """
    gid = _ghidra()
    archive = ARCHIVES / f"{fixture}.bin"
    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        if not archive.exists():
            if src is None or not shaderbuild.toolchain_available():
                pytest.skip(f"no fixture {archive.name} and no Metal toolchain")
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
                # A directory of its own, NOT scripts/. Ghidra compiles every
                # script on the path, and some of the repo's other scripts do
                # not compile against 12.1.3 -- one bad neighbour aborts the
                # run and the failure reads as a loader problem.
                "-scriptPath",
                str(ROOT / "tests" / "ghidra_scripts"),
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
    return _import("compute_one", ONE_SHADER)


@pytest.fixture(scope="module")
def three():
    return _import("compute_three", THREE_SHADERS)


@pytest.fixture(scope="module")
def render():
    return _import("render_vf")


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


def test_render_pipelines_load(render):
    """__TEXT,__vertex and __TEXT,__fragment, which no compute archive produces.

    Until scripts/generate_binary_archive.swift learned to build render
    pipelines, no archive this repository could produce contained either
    section, so the loader's handling of them had never been executed once.
    """
    assert "Import succeeded" in render, render[-2000:]
    blocks = set(re.findall(r"DUMPCHECK block (\S+)", render))
    assert {"__vertex", "__fragment"} <= blocks, (
        f"expected a block for each render stage, got {sorted(blocks)}"
    )
    # Both stages are containers and both must be descended into.
    assert render.count("nested Mach-O object(s); descending") >= 2, (
        "a render stage was mapped without descending into its nested Mach-O"
    )


def test_render_shader_instructions_are_not_claimed_wrongly(render):
    """The grammar does not model vertex/fragment code, and must not pretend to.

    The derivation corpus is entirely `kernel void` compute shaders, so render
    shaders reach encodings it has never seen: the decoder stalls on both
    stages of this fixture -- vertex at byte 110, fragment at byte 64. Ghidra
    renders what it cannot decode as UNKNOWN, which is the honest outcome and
    is asserted here so that a future change which starts *silently* decoding
    render code has to come with evidence.
    """
    assert "UNKNOWN" in render, (
        "no UNKNOWN in a render archive. Either the grammar learned the "
        "vertex/fragment encodings -- in which case docs/VALIDATION.md needs "
        "the evidence and this test needs updating -- or something is framing "
        "bytes it does not understand."
    )


def test_annotations_do_not_contradict_the_disassembly(one):
    """An analyzer comment must not disagree with the operand beside it.

    The analyzer used to carry its own special-register table, G13-era and
    disagreeing with the decoder's, and recompute the register index from the
    instruction bytes. On a compute kernel that produced

        get_sr 0x3,thread_position_in_grid.x   ; dispatch_quadgroups_per_threadgroup.z

    -- two answers on one line, the comment being the wrong one. It now reads
    the name the grammar rendered and only adds the CUDA equivalent, so the two
    cannot drift apart. This asserts the shape of that: wherever a special
    register is named and commented, the comment is a CUDA note and not a
    second, different register name.
    """
    for line in one.splitlines():
        if "DUMPCHECK insn" not in line or ";" not in line:
            continue
        insn, _, comment = line.partition(";")
        comment = comment.replace("(GhidraScript)", "").strip()
        if "get_sr" not in insn:
            continue
        assert comment.startswith("CUDA: "), (
            f"a get_sr annotation is not a CUDA note: {comment!r}"
        )
        # And it must not name a register other than the one just printed.
        assert "_in_" not in comment.replace("CUDA: ", ""), (
            f"the comment names a second special register: {line.strip()}"
        )


@pytest.fixture(scope="module")
def rich():
    """A shader touching every analyzer pass: memory, barrier, branch, SIMD."""
    return _import("compute_rich")


def test_the_analyzer_annotates_g16_code(rich):
    """The analyzer's passes must recognise the grammar M4 binaries load.

    Every predicate in AppleGpuAnalyzer matched G13 mnemonics only --
    device_load, threadgroup_barrier, texture_sample -- while the derived G16
    grammar, which is what an M4 archive loads, says load, barrier, tex. Four
    passes therefore annotated nothing on real M4 code and reported success
    doing it. Pass 7 was worse: the class header advertised cross-lane
    detection and no such pass had ever existed.

    So this asserts the annotations by category rather than counting them,
    because a count can be satisfied by one pass firing repeatedly.
    """
    comments = [
        line.split(";", 1)[1].replace("(GhidraScript)", "").strip()
        for line in rich.splitlines()
        if "DUMPCHECK insn" in line and ";" in line
    ]
    joined = " | ".join(comments)
    assert comments, f"the analyzer annotated nothing:\n{rich[-2000:]}"
    for want, why in [
        ("memory", "the memory pass"),
        ("Barrier", "the synchronization pass"),
        ("cross-lane", "the cross-lane pass, which never existed before"),
        ("CUDA:", "the special-register pass"),
    ]:
        assert want in joined, f"{why} produced no annotation. Got: {joined[:400]}"


def test_the_analyzer_does_not_annotate_with_g13_only_vocabulary(rich):
    """A regression guard on the shape of the old bug.

    If the passes go back to matching only G13 spellings they will fall silent
    rather than fail, so the check is that the G16 names DID produce comments,
    not merely that no exception was raised.
    """
    lines = [ln for ln in rich.splitlines() if "DUMPCHECK insn" in ln]
    annotated = [ln for ln in lines if ";" in ln]
    assert len(annotated) >= 4, (
        f"only {len(annotated)} of {len(lines)} instructions annotated; the "
        "analyzer is probably matching G13 mnemonics against G16 code again"
    )
