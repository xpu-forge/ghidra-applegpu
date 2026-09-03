"""Pin how badly the SLEIGH grammar decodes real Apple M4 code.

The grammar's problem is not that it is incomplete, it is that most of what it
emits on real M4 code is wrong, and the aggregate "UNKNOWN rate" hides that: a
change can lower the UNKNOWN rate by decoding more bytes at the wrong offset
and look like progress. So four things are pinned separately, and each may only
move in one direction:

  UNKNOWN + no-decode   bytes the grammar cannot decode at all. This is the one
                        figure that stays meaningful after the grammar is
                        generated from the derived tables -- it is a fact about
                        the grammar whoever wrote the tables -- so it is the
                        primary gate.
  boundary agreement    of the instructions the grammar DOES emit, the fraction
                        beginning where the derived decoder says an instruction
                        begins.
  exact                 those that are also the right length.
  mis-aligned           emitted instructions that begin mid-instruction. Bounded
                        from above on its own, because trading an UNKNOWN for a
                        confident decode of the middle of something else makes
                        the disassembler worse while improving the UNKNOWN rate.

CIRCULARITY. Only the first is independent once the grammar is generated from
tools/derive/. The other three then measure agreement between a grammar and the
tables it was built from, which cannot fail for the right reasons. They are
still worth pinning -- they catch a generator that drops constructors or gets
lengths wrong -- but a rise in them is not evidence the ISA model is correct.

Skips cleanly without the harness environment, the way the end-to-end tests
skip without the Metal toolchain. It needs a PRIVATE Ghidra install, because
running it installs a processor module into that tree:

    cp -a "$GHIDRA_INSTALL_DIR" /tmp/ghidra-test
    GHIDRA_TEST_INSTALL=/tmp/ghidra-test pytest tests/test_grammar_agreement.py

Everything else -- the Module.manifest, the extracted shader bodies -- is
created by scripts/validation/testenv.sh.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "derive"))

grammar_agreement = pytest.importorskip("grammar_agreement")

SWEEP = ROOT / "scripts" / "validation" / "sweep_shaders.sh"
KERNELS = ROOT / "test" / "kernels"

# The corpus is fixed and checked in, so these are exact, not sampled. Pinning
# them also pins the harness: a sweep that silently drops binaries -- which it
# used to do -- lands here as a shape mismatch rather than as a better score.
SHADERS = 13
SWEPT_BYTES = 4110
REF_INSNS = 501

# Measured on 13 M4 Max shader bodies, offset 0x40 to end. G13 and G14 share
# one grammar and G15 and G16 share the other; the two sweeps are byte
# identical within each pair, so one variant of each pair is pinned.
BASELINE = {
    "G13": {
        "stream_items": 1262,
        "emitted": 493,
        "undecoded_items": 769,  # UNKNOWN + no-decode
        "misaligned": 404,
        "boundary": 89,
        "exact": 19,
    },
    "G16": {
        "stream_items": 1406,
        "emitted": 348,
        "undecoded_items": 1058,
        "misaligned": 265,
        "boundary": 83,
        "exact": 20,
    },
}


def _harness():
    """The private-Ghidra harness environment, or a skip."""
    gid = os.environ.get("GHIDRA_INSTALL_DIR")
    if not gid or not os.path.isdir(gid):
        pytest.skip("GHIDRA_INSTALL_DIR not set or invalid")
    gti = os.environ.get("GHIDRA_TEST_INSTALL")
    if not gti or not os.path.isdir(os.path.join(gti, "Ghidra", "Processors")):
        pytest.skip(
            "GHIDRA_TEST_INSTALL not set to a private Ghidra copy; "
            "see the module docstring"
        )
    if os.path.realpath(gti) == os.path.realpath(gid):
        pytest.skip("GHIDRA_TEST_INSTALL must be a private copy, not the install")
    if not SWEEP.exists():
        pytest.skip(f"missing {SWEEP}")
    return gid, gti


_CACHE = {}


def _measure(variant):
    """Sweep one variant and return the categorised summary."""
    if variant in _CACHE:
        return _CACHE[variant]
    _harness()
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "sweep.txt")
        env = dict(os.environ, REPO=str(ROOT), WORKDIR=td)
        r = subprocess.run(
            ["bash", str(SWEEP), str(ROOT / "data" / "languages"), variant, out],
            capture_output=True,
            text=True,
            timeout=1800,
            env=env,
        )
        if r.returncode != 0:
            # An incomplete sweep must never be scored: the comparison is over
            # whatever survived, so every rate it prints is flattering.
            raise AssertionError(
                f"sweep_shaders.sh {variant} failed ({r.returncode}):\n"
                + "\n".join((r.stderr or r.stdout).splitlines()[-20:])
            )
        per_file = grammar_agreement.measure(out, KERNELS)
        s = grammar_agreement.summarise(per_file)
    _CACHE[variant] = (per_file, s)
    return _CACHE[variant]


def _check(variant):
    per_file, s = _measure(variant)
    base = BASELINE[variant]
    c = s["counts"]
    undec = c.get(grammar_agreement.UNKNOWN, 0) + c.get(grammar_agreement.NODECODE, 0)

    assert len(per_file) == SHADERS, (
        f"{variant}: swept {len(per_file)} shader bodies, expected {SHADERS} -- "
        "the harness dropped binaries, so nothing below is comparable"
    )
    assert s["swept_bytes"] == SWEPT_BYTES, (
        f"{variant}: swept {s['swept_bytes']} bytes, expected {SWEPT_BYTES}"
    )
    assert s["ref_insns"] == REF_INSNS, (
        f"{variant}: the derived decoder now frames {s['ref_insns']} "
        f"instructions, not {REF_INSNS}. The reference moved, so the boundary "
        "and length baselines below have to be re-derived, not relaxed."
    )
    # (1) the non-circular gate
    assert undec <= base["undecoded_items"], (
        f"{variant}: {undec} stream items do not decode, was "
        f"{base['undecoded_items']}. The grammar got worse."
    )
    # (2) an UNKNOWN traded for a decode of the middle of another instruction
    #     is not progress; it is a wrong answer that does not announce itself.
    assert c.get(grammar_agreement.MISALIGNED, 0) <= base["misaligned"], (
        f"{variant}: {c.get(grammar_agreement.MISALIGNED, 0)} emitted "
        f"instructions start mid-instruction, was {base['misaligned']}"
    )
    # (3) and (4) circular once the grammar is generated from the tables, but
    #     they still catch a generator that loses constructors or lengths.
    boundary = c.get(grammar_agreement.EXACT, 0) + c.get(grammar_agreement.MISSIZED, 0)
    assert boundary >= base["boundary"], (
        f"{variant}: {boundary} emitted instructions start on a real boundary, "
        f"was {base['boundary']}"
    )
    assert c.get(grammar_agreement.EXACT, 0) >= base["exact"], (
        f"{variant}: {c.get(grammar_agreement.EXACT, 0)} emitted instructions "
        f"are right offset AND right length, was {base['exact']}"
    )


def test_g13_does_not_regress():
    """G13/G14 grammar, 13 real M4 shader bodies."""
    _check("G13")


@pytest.mark.slow
def test_g16_does_not_regress():
    """G15/G16 grammar. A second 13-JVM sweep, so on request only."""
    _check("G16")


def test_classification_is_disjoint_and_total():
    """The categories partition the sweep; nothing is counted twice or lost.

    Runs without Ghidra: it feeds the classifier a stream built from the
    derived decoder itself, with three deliberate faults planted in it.
    """
    import agx_decode
    import realcov

    text = realcov.text_section(KERNELS / "simple_add_m4max.bin")
    ref_insns = list(agx_decode.decode(text))
    ref = {i.off: len(i.raw) for i in ref_insns}

    # exact, exact, mis-sized (2 bytes short), then a mid-instruction decode,
    # then an UNKNOWN, then a no-decode.
    a, b, cc = ref_insns[0], ref_insns[1], ref_insns[2]
    stream = [
        (a.off, len(a.raw), "op a", None),
        (b.off, len(b.raw), "op b", None),
        (cc.off, len(cc.raw) - 2, "op c", None),
        (cc.off + 2, 2, "op d", None),
        (cc.off + 4, 2, "UNKNOWN 0x1234", None),
        (cc.off + 6, 2, "<no-decode>", grammar_agreement.NODECODE),
    ]
    got = [k for _o, _n, _t, k in grammar_agreement.classify(stream, ref)]
    assert got == [
        grammar_agreement.EXACT,
        grammar_agreement.EXACT,
        grammar_agreement.MISSIZED,
        grammar_agreement.MISALIGNED,
        grammar_agreement.UNKNOWN,
        grammar_agreement.NODECODE,
    ], got

    # One length error, and everything after it until the stream resynchronises
    # belongs to that one episode -- the count of mis-aligned items is damage,
    # not a count of independent bugs.
    eps = grammar_agreement.episodes(grammar_agreement.classify(stream, ref), ref)
    assert len(eps) == 1, eps
    assert eps[0]["cause_off"] == cc.off
    assert eps[0]["cause_class"] == grammar_agreement.MISSIZED
    assert eps[0]["nitems"] == 3


def test_no_decode_lines_are_not_counted_as_decodes():
    """ "?? <no-decode>" is not an emitted instruction.

    Counting it as one inflated the emitted count from 493 to 505 on G13 and
    put twelve items that decode nothing into the denominator of the boundary
    rate, which is a rate over things the grammar claims to understand.
    """
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "sweep.txt"
        f.write_text(
            "k\tINSN 40 aabbccdd some_op r0\n"
            "k\tINSN 44 ?? <no-decode>\n"
            "k\tSWEEP 1 1 8\n"
        )
        stream = grammar_agreement.grammar_stream(f)["k"]
    assert [i[3] for i in stream] == [None, grammar_agreement.NODECODE]
    assert stream[0][1] == 4 and stream[1][1] == 2

    got = grammar_agreement.classify(stream, {0x40: 4, 0x44: 6})
    assert [i[3] for i in got] == [
        grammar_agreement.EXACT,
        grammar_agreement.NODECODE,
    ]
    s = grammar_agreement.summarise(
        {
            "k": {
                "items": got,
                "ref": {0x40: 4, 0x44: 6},
                "refi": {},
                "episodes": [],
                "nbytes": 10,
                "ref_insns": 2,
            }
        }
    )
    assert s["emitted"] == 1, "a no-decode is not an emitted instruction"
