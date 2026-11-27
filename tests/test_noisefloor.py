"""The decoder must frame real shader code and refuse noise.

100% framing on real binaries is only meaningful beside what the same decoder
does to bytes that are not shaders. Both community models of this ISA fail
exactly this test on M4-class code -- one of them consumes more random bytes
than real ones -- so it is the control this project's own headline figure has
to survive.

Needs no toolchain and no GPU: the real bodies are checked-in binaries and the
random ones are seeded.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "derive"))

noisefloor = pytest.importorskip("noisefloor")


@pytest.fixture(scope="module")
def measured():
    import random

    real = noisefloor.real_bodies()
    assert real, "no *_m4max.bin under test/kernels/"
    sizes = [len(t) for t in real]
    rng = random.Random(noisefloor.SEED)
    return (
        noisefloor.measure(real),
        noisefloor.measure(noisefloor.random_bodies(sizes, 200, rng)),
    )


def test_real_code_frames_completely(measured):
    (rf, rn, rd, rt), _ = measured
    assert (rf, rn) == (13, 13), f"real bodies framed {rf}/{rn}, expected 13/13"
    assert rd == rt, f"real bodies consumed {rd}/{rt} bytes, expected all"


def test_noise_is_refused(measured):
    _, (nf, nn, nd, nt) = measured
    # Pinned generously. The measured values are 0/200 framed and 0.3% of bytes;
    # these gates exist to catch a decoder that has become permissive, not to
    # pin a number that legitimate work might move by a little.
    assert nf <= 2, f"{nf}/{nn} random bodies framed end to end -- decoder is a sieve"
    assert 100 * nd / nt < 5.0, (
        f"consumed {100 * nd / nt:.1f}% of random bytes; a permissive length "
        "rule tiles almost anything, so this is the sieve check"
    )


def test_separation_is_large(measured):
    (_, _, rd, rt), (_, _, nd, nt) = measured
    sep = 100 * rd / rt - 100 * nd / nt
    assert sep > 80.0, (
        f"only {sep:.1f} points between real code and noise. Both community "
        "AGX models score at or below their own noise floor on M4 code; this "
        "project's figures must not."
    )


# ---------------------------------------------------------------------------
# The harder control: real AGX-family code from a generation this does not model.
# ---------------------------------------------------------------------------

# Measured 2026-09-05. Ceilings, not equalities: the decoder refusing MORE
# foreign code is progress and must not fail here.
FOREIGN_FRAMED_MAX = 12  # of 200 bodies
FOREIGN_BYTES_MAX = 0.12  # fraction of bytes consumed
FOREIGN_SEPARATION_MIN = 85.0  # points below real code


@pytest.fixture(scope="module")
def foreign():
    """Bodies built from Mesa's AGX2 corpus, or skip if it is not available.

    The corpus is not in this repository. Set MESA_DIR to the root of a local
    Mesa checkout; the test reads $MESA_DIR/src/asahi/isa/test/cases.txt.
    """
    import random

    real = noisefloor.real_bodies()
    if not real:
        pytest.skip("no *_m4max.bin under test/kernels/")
    if not noisefloor.mesa_encodings():
        pytest.skip("Mesa AGX2 corpus not available; set MESA_DIR to a Mesa checkout")
    sizes = [len(t) for t in real]
    import realcov

    bodies = noisefloor.foreign_bodies(
        sizes, 200, random.Random(noisefloor.SEED + 1), real[0][: realcov.ENTRY]
    )
    return noisefloor.measure(real), noisefloor.measure(bodies)


def test_foreign_agx_code_is_refused_too(foreign):
    """Random bytes are the easy control; another generation's code is the hard one.

    Mesa's AGX2 encodings are real AGX-family instructions that this decoder
    must still refuse -- across 555 of them and 501 real M4 instructions, not
    one whole encoding is shared. They are structured in a way random bytes are
    not, so the decoder consumes measurably more of them, and that is exactly
    why they are worth testing: a change that starts accepting foreign code
    would move this long before it moved the random-byte floor.

    A GATE, NOT A TARGET. Tuning the decoder against this corpus would be
    fitting to Mesa.
    """
    (_rf, _rn, rd, rt), (ff, fn, fd, ft) = foreign
    assert fn == 200
    assert ff <= FOREIGN_FRAMED_MAX, (
        f"{ff}/200 foreign-ISA bodies framed end to end, above the {FOREIGN_FRAMED_MAX} "
        "measured. The decoder is accepting code from a generation it does not model."
    )
    assert fd / ft <= FOREIGN_BYTES_MAX, (
        f"{100 * fd / ft:.1f}% of foreign-ISA bytes consumed, above "
        f"{100 * FOREIGN_BYTES_MAX:.0f}%"
    )
    sep = 100 * rd / rt - 100 * fd / ft
    assert sep >= FOREIGN_SEPARATION_MIN, (
        f"only {sep:.1f} points between real M4 code and another generation's; "
        f"was {FOREIGN_SEPARATION_MIN}"
    )


def test_the_foreign_control_is_harder_than_the_random_one(foreign):
    """If it were not, it would add nothing over the random-byte floor."""
    import random

    real = noisefloor.real_bodies()
    sizes = [len(t) for t in real]
    _, (_ff, _fn, fd, ft) = foreign
    nf, nn, nd, nt = noisefloor.measure(
        noisefloor.random_bodies(sizes, 200, random.Random(noisefloor.SEED))
    )
    assert fd / ft > nd / nt, (
        "foreign AGX code is not consumed more readily than random bytes, so it "
        "is not the harder control this test claims it is"
    )
