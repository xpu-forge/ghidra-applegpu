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
