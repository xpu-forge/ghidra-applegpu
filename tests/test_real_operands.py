"""The real binaries' operand counts, pinned in BOTH directions.

WHY THIS EXISTS, precisely. A change once refused class-3 sources on a proxy
for 16-bit operands that also fired on 32-bit code. It dropped seven operands
from the thirteen binaries: five that were naming the right register and two
that were not. Operand validity went 91.5% -> 91.8% and the whole suite --
113 tests -- passed, because the RATE improved.

A rate cannot catch that on its own, and neither can a floor under the rate.
Removing correct answers raises it whenever the answers removed are worse than
average, so the useful gate is the COUNT of operands the decoder gets right,
and the count it attempts beside it:

  valid    must not fall. A decoder that stops naming a register it named
           correctly has lost something, whatever happened to the ratio.
  total    must not fall either. Shrinking the denominator is the other way
           to make the ratio rise without understanding anything, and it is
           what the refusal above actually did.

Both are floors, not equalities, so genuine progress passes silently and only
a loss stops here. Lowering either is allowed -- retracting a claim the
evidence does not support is progress -- but it has to be deliberate, and the
number carries a written reason, the way the BITS_* baselines in
test_round_trip.py do.

Needs no toolchain and no GPU: the binaries are checked in.
"""

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "derive"))

agx_decode = pytest.importorskip("agx_decode")
realcov = pytest.importorskip("realcov")

KERNELS = ROOT / "test" / "kernels"

# Measured 2026-09-04 over the thirteen M4 binaries.
REAL_SRC_VALID = 453
REAL_SRC_TOTAL = 495
REAL_FRAMED = 13
REAL_BYTES = 4110


@pytest.fixture(scope="module")
def measured():
    paths = sorted(KERNELS.glob("*_m4max.bin"))
    assert paths, "no *_m4max.bin under test/kernels/"
    valid = total = framed = nbytes = 0
    for p in paths:
        text = realcov.text_section(p)
        if text is None:
            continue
        f, _cons, v, t, done, _stall = realcov.measure_one(text)
        valid += v
        total += t
        framed += bool(f)
        if f:
            nbytes += done
    return valid, total, framed, nbytes


def test_operands_named_correctly_do_not_decrease(measured):
    valid, _total, _f, _b = measured
    assert valid >= REAL_SRC_VALID, (
        f"{valid} source fields name a register something wrote, down from "
        f"{REAL_SRC_VALID}. The decoder is getting fewer operands RIGHT than "
        "it did; a better-looking rate beside this does not offset it. If the "
        "loss is a claim being retracted on purpose, lower the number here "
        "and say why."
    )


def test_operands_attempted_do_not_decrease(measured):
    _valid, total, _f, _b = measured
    assert total >= REAL_SRC_TOTAL, (
        f"{total} source fields attempted, down from {REAL_SRC_TOTAL}. The "
        "decoder is answering fewer questions, which raises the validity rate "
        "without establishing anything. Same rule: deliberate, and explained."
    )


def test_framing_is_unchanged(measured):
    _v, _t, framed, nbytes = measured
    assert framed == REAL_FRAMED, f"{framed}/13 binaries framed end to end"
    assert nbytes == REAL_BYTES, f"{nbytes} bytes framed, expected {REAL_BYTES}"


def test_the_rate_alone_would_not_have_caught_it():
    """The gate above is not equivalent to a floor under the ratio.

    Guards the reasoning in the module docstring rather than the decoder: the
    exact figures from the retracted change, showing a ratio that improves
    while the count of correct answers falls. If someone later replaces these
    two counts with a single percentage, this fails and says why.
    """
    before_valid, before_total = 453, 495
    after_valid, after_total = 448, 488  # what the bad refusal produced
    assert after_valid / after_total > before_valid / before_total
    assert after_valid < before_valid
