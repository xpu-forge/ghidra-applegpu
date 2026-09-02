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


@pytest.mark.parametrize("ty,expr", [
    ("float", "1.0 / a[idx]"),
    ("half",  "(half)1.0 / a[idx]"),
    ("float", "rsqrt(a[idx])"),
    ("float", "trunc(a[idx])"),
    ("int",   "a[idx] & b[idx]"),
    ("int",   "popcount(a[idx])"),
])
def test_still_decodes(ty, expr, workdir):
    """Forms whose length is pinned by direct evidence.

    A length search that optimises a whole-corpus score can improve it while
    breaking one of these -- it did, for `1.0 / a`, by four streams' worth. The
    point of these is to make that fail loudly.
    """
    text = _build(ty, expr, workdir)
    ops = _ops(text)
    store = next(i for i in agx_decode.decode(text) if i.kind == "store")
    assert ops, f"{expr} produced no decodable operations"
    writers = [i.raw[3] for i in agx_decode.decode(text) if i.kind == "load"]
    writers += [o.dest for o in ops if o.dest is not None]
    assert store.raw[3] in writers


def test_no_length_contradicts_direct_evidence():
    """No table entry may disagree with a single-instruction body.

    Where the body between the loads and the store IS one instruction, its
    length is its byte count and its destination must be the register the store
    reads. A whole-corpus search has twice raised its score by overwriting such
    an entry; this makes that a failure rather than a surprise.
    """
    audit = pytest.importorskip("audit")
    if not shaderbuild.toolchain_available():
        pytest.skip("no Metal toolchain")
    bad = audit.contradictions()
    assert not bad, "\n".join(
        f"{k[0]} {','.join(hex(x) for x in k[1:])}: table {cur}, direct {want}"
        for k, cur, want, _ in bad)
