"""End-to-end decode checks against the live Metal toolchain.

These compile a shader, extract native code and check the decode, so they catch
regressions that unit tests on fixed byte strings cannot -- in particular a
length table entry that improves an aggregate score while breaking a case that
was previously derived and verified.

Skipped where the toolchain or a GPU is unavailable.
"""
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "derive"))

agx_decode = pytest.importorskip("agx_decode")
corpus = pytest.importorskip("corpus")
shaderbuild = pytest.importorskip("shaderbuild")


@pytest.fixture(scope="module")
def workdir():
    with tempfile.TemporaryDirectory() as td:
        yield td


def _build(ty, expr, workdir):
    try:
        return shaderbuild.build(corpus.kernel(ty, expr, 4), "t", workdir)
    except shaderbuild.BuildError as e:
        pytest.skip(f"toolchain unavailable: {e}")


def _ops(text):
    return [i for i in agx_decode.decode(text)
            if i.kind in ("alu", "minmax", "unary", "math")]


@pytest.mark.parametrize("ty,expr,mnemonic", [
    ("float", "a[idx] + b[idx]", "fadd"),
    ("float", "a[idx] * b[idx]", "fmul"),
    ("float", "a[idx] - b[idx]", "fadd"),      # subtraction is add-with-negate
    ("half",  "a[idx] + b[idx]", "fadd"),
    ("float", "(a[idx]*b[idx]) + c[idx]", "fma"),
    ("float", "floor(a[idx])", "floor"),
    ("float", "exp2(a[idx])", "exp2"),
    ("int",   "min(a[idx],b[idx])", "min.s32"),
    ("float", "min(a[idx],b[idx])", "fmin"),
])
def test_mnemonic_and_destination(ty, expr, mnemonic, workdir):
    text = _build(ty, expr, workdir)
    ops = _ops(text)
    store = next(i for i in agx_decode.decode(text) if i.kind == "store")
    assert mnemonic in [o.mnemonic for o in ops], f"{expr} decoded as {[o.mnemonic for o in ops]}"
    assert ops[-1].dest == store.raw[3], "final destination is not the register the store reads"


def test_subtraction_is_add_with_negated_source(workdir):
    """a - b and a + (-b) compile to byte-identical code.

    The finding that subtraction is not a distinct opcode rests on this, so it
    is checked against the toolchain rather than against a recorded byte string.
    """
    assert _build("float", "a[idx] - b[idx]", workdir) == \
           _build("float", "a[idx] + (-b[idx])", workdir)
