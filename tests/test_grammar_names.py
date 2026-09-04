"""Pin the grammar's MNEMONICS to the decoder's.

`test_grammar_agreement.py` pins where the grammar puts instruction
boundaries. This pins what it calls them, which is a separate thing and has
drifted before: `scripts/gen_agx_derived_sleigh.py` used to carry operation
names of its own, `tools/derive/agx_decode.py` renamed the class-2 family to
`csel.*` / `cmp.*` / `cond_combine`, and a Ghidra user went on reading `minmax`
for bytes `tools/derive` had stopped calling that. Nothing failed, because
nothing compared the two. This is that comparison.

WHAT IS ASSERTED, and the two directions matter equally:

  no wrong name    every constructor that claims a real encoding must carry
                   the decoder's mnemonic for it, or an honest generalisation
                   of it (`grammar_names.covers`). `fmin` where the decoder
                   says `fmax` fails; so does `csel.flt` where the decoder will
                   only commit to `csel`.
  no lost name     the number of EXACT matches may not fall. Generalisation is
                   allowed but not free: without this, every mnemonic could
                   decay to `math?` and still pass the check above.
  no byte values   a mnemonic may not contain a `=`. The decoder marks a form
                   whose operation it has not established by writing the bytes
                   it could not read into the name -- `math?b1=0x01,b2=0x0c` --
                   and those digits are encoding, not an operation. The
                   generator cuts them off at the `?` and re-emits them as
                   operands; this catches a regeneration that stops doing that
                   and starts baking byte values into the grammar.

CIRCULARITY, stated plainly, in the spirit of the module beside this one: the
.sinc is generated from the decoder, so on a freshly regenerated tree this
cannot fail for a good reason. What it catches is the tree that is NOT freshly
regenerated -- a decoder edit with a stale .sinc beside it, which is the drift
that actually happened -- and a generator that loses a name on the way out.

The first four tests need neither Ghidra nor the Metal toolchain. The corpus
test skips without a shader build cache or `xcrun metal`, and the sweep test
skips without a PRIVATE Ghidra install, both the way their neighbours do.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "derive"))

grammar_names = pytest.importorskip("grammar_names")

SINC = ROOT / "data" / "languages" / "applegpu_derived.sinc"
KERNELS = ROOT / "test" / "kernels"
SWEEP = ROOT / "scripts" / "validation" / "sweep_shaders.sh"

# Exact, not sampled: the corpora are fixed. Pinning the totals as well as the
# scores means a harness that silently drops binaries lands here as a shape
# mismatch rather than as a better-looking score.
REAL_INSNS = 490  # the 13 M4 binaries, less the entry preamble
# 476 before `mulhi` was named. The two instructions it names in the real
# binaries moved from exact (`math?` on both sides) to generalised (`mulhi`
# against `math?`), which `covers` accepts and `wrong` still pins at 0.
REAL_EXACT = 474
CORPUS_INSNS = 4890  # the 534-shader corpus
# 4872 before the class-7 half forms were named, and the drop is deliberate.
# Those 14 instructions used to be `math?` in the decoder AND `math?` in the
# grammar, which scored as an exact match between two placeholders. The decoder
# now calls them floor/ceil/rint/trunc/rsqrt/exp2/log2 at .f16, so they score as
# generalised instead -- the grammar still answers `math?`, which `covers`
# accepts. Nothing became wrong: `wrong` is pinned at 0 separately, and the 18
# FLOAT instructions of the same family were already generalised here before
# this change, for the same reason. Rendering one exactly means pinning byte[6]
# and byte[7], 16 bits, which is past the generator's split budget -- so it is
# the CORPUS INSTANCES that generalise, not the vocabulary: MNEMONICS below
# still gains the three names whose rectangles the budget does reach.
CORPUS_EXACT = 4856
# 171 before the class-7 half forms were named; 174 with them; 173 now.
# The one that went is `quad_shuffle.r8` -- a name with a LANE NUMBER in it,
# which is a rectangle-sampling artefact rather than a lost operation, and the
# reason this count wobbles by one when the decoder changes at all.
MNEMONICS = 173  # distinct mnemonics the grammar can emit


def _index():
    if not SINC.exists():
        pytest.skip(f"missing {SINC}")
    return grammar_names.by_length(grammar_names.constructors(SINC))


def test_real_binaries_carry_the_decoders_names():
    """13 genuine M4-class binaries, every instruction the decoder frames."""
    s = grammar_names.check(_index(), grammar_names.kernel_insns(KERNELS))
    assert s["total"] == REAL_INSNS, (
        f"the decoder now frames {s['total']} instructions in the real "
        f"binaries, not {REAL_INSNS}; the reference moved, so the counts below "
        "have to be re-derived rather than relaxed"
    )
    assert not s["wrong"], (
        "the grammar names encodings differently from the decoder:\n"
        + "\n".join(
            f"  {v:4d}  decoder={k[0]}  grammar={k[1]}"
            for k, v in s["wrong"].most_common()
        )
    )
    assert not s["unclaimed"], f"no constructor of that length: {s['unclaimed']}"
    assert s["exact"] >= REAL_EXACT, (
        f"{s['exact']} instructions get the decoder's exact mnemonic, was "
        f"{REAL_EXACT}. Every remaining one is a constructor spanning more "
        "than one operation and saying so, which is allowed -- but the number "
        "of them may not grow silently."
    )


def test_no_mnemonic_carries_raw_byte_values():
    """No `math?b1=0x01,b2=0x0c` in the grammar."""
    bad = sorted({c[3] for c in grammar_names.constructors(SINC) if "=" in c[3]})
    assert not bad, f"mnemonics with an encoded byte value baked in: {bad[:10]}"


def test_the_vocabulary_does_not_change_size_silently():
    """A mnemonic appearing or vanishing is a decoder change worth noticing."""
    names = {c[3] for c in grammar_names.constructors(SINC)}
    assert len(names) == MNEMONICS, (
        f"{len(names)} distinct mnemonics, expected {MNEMONICS}. If "
        "agx_decode.py learned or lost a name this is the expected failure: "
        "regenerate the .sinc and move the number."
    )


def test_covers_is_a_generalisation_relation_and_not_a_wildcard():
    """The relation the tests above lean on, with the failures planted.

    Runs without Ghidra, without the toolchain and without the .sinc: it is a
    property of `covers` alone.
    """
    c = grammar_names.covers
    # allowed
    assert c("csel.flt", "csel.flt", "minmax")
    assert c("csel", "csel.flt", "minmax")  # family, cut at the dot
    assert c("barrier?", "barrier.threadgroup", "math")  # marked unknown
    assert c("math?", "exp2", "math")  # class label
    assert c("simd_shuffle_down", "simd_shuffle_down.16", "math")
    # refused
    assert not c("fmin", "fmax", "minmax"), "a different operation"
    assert not c("csel.flt", "csel", "minmax"), "more specific than the decoder"
    assert not c("csel", "cmp.flt", "minmax"), "a different family"
    assert not c("minmax", "csel.flt", "minmax"), (
        "the exact drift this file exists for: a name the decoder no longer "
        "gives, without the `?` that would mark it as not established"
    )
    assert not c("math?", "exp2", "unary"), "the wrong class label"


def test_stem_cuts_operands_and_byte_payloads_and_nothing_else():
    s = grammar_names.stem
    assert s("mov #0x1f", "mov") == "mov"
    assert s("endif 3", "ctrl") == "endif"
    assert s("math?b1=0x01,b2=0x0c", "math") == "math?"
    assert s("alu4?op=5", "alu") == "alu4?"
    assert s("csel.flt.32", "minmax") == "csel.flt.32"
    assert s("atomic.tg.min.s32", "atomic") == "atomic.tg.min.s32"
    assert s(None, "minmax") == "minmax?", "a form with no established name"
    assert grammar_names.payload_bytes("math?b1=0x01,b6=0xb0") == frozenset((1, 6))
    assert grammar_names.payload_bytes("csel.flt") == frozenset()


def test_shader_corpus_carries_the_decoders_names():
    """The 534-shader corpus. Skips without a build cache or `xcrun metal`."""
    with tempfile.TemporaryDirectory() as td:
        try:
            insns = list(grammar_names.corpus_insns(td))
        except Exception as e:  # noqa: BLE001 -- shaderbuild raises broadly
            pytest.skip(f"shader corpus unavailable: {type(e).__name__}: {e}")
        if not insns:
            pytest.skip("shader corpus built nothing")
        s = grammar_names.check(_index(), insns)
    assert s["total"] == CORPUS_INSNS, (
        f"the decoder now frames {s['total']} corpus instructions, not "
        f"{CORPUS_INSNS}; re-derive the counts rather than relaxing them"
    )
    assert not s["wrong"], (
        "the grammar names corpus encodings differently from the decoder:\n"
        + "\n".join(
            f"  {v:4d}  decoder={k[0]}  grammar={k[1]}"
            for k, v in s["wrong"].most_common()
        )
    )
    assert s["exact"] >= CORPUS_EXACT, (
        f"{s['exact']} corpus instructions get the exact mnemonic, was {CORPUS_EXACT}"
    )


@pytest.mark.slow
def test_ghidra_emits_the_decoders_names():
    """What Ghidra actually prints, not what the .sinc says it should.

    The check above reads the .sinc and works out which constructor claims each
    encoding. This runs the real disassembler over the real binaries and reads
    the mnemonic off the listing, so it also catches the .sinc being right and
    the compiled .sla being stale or the pattern resolution going somewhere
    else. Thirteen headless JVMs, so it is on request only.

    Needs a PRIVATE Ghidra install -- running it installs a processor module
    into that tree -- exactly as test_grammar_agreement.py does:

        cp -a "$GHIDRA_INSTALL_DIR" /tmp/ghidra-test
        GHIDRA_TEST_INSTALL=/tmp/ghidra-test pytest tests/test_grammar_names.py
    """
    import agx_decode
    import grammar_agreement
    import realcov

    gid = os.environ.get("GHIDRA_INSTALL_DIR")
    if not gid or not os.path.isdir(gid):
        pytest.skip("GHIDRA_INSTALL_DIR not set or invalid")
    gti = os.environ.get("GHIDRA_TEST_INSTALL")
    if not gti or not os.path.isdir(os.path.join(gti, "Ghidra", "Processors")):
        pytest.skip(
            "GHIDRA_TEST_INSTALL not set to a private Ghidra copy; see the docstring"
        )
    if os.path.realpath(gti) == os.path.realpath(gid):
        pytest.skip("GHIDRA_TEST_INSTALL must be a private copy, not the install")
    if not SWEEP.exists():
        pytest.skip(f"missing {SWEEP}")

    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "sweep.txt")
        r = subprocess.run(
            ["bash", str(SWEEP), str(ROOT / "data" / "languages"), "G16", out],
            capture_output=True,
            text=True,
            timeout=1800,
            env=dict(os.environ, REPO=str(ROOT), WORKDIR=td),
        )
        assert r.returncode == 0, (
            "sweep_shaders.sh G16 failed; an incomplete sweep must never be "
            "scored:\n" + "\n".join((r.stderr or r.stdout).splitlines()[-20:])
        )
        stream = grammar_agreement.grammar_stream(out)

    checked = 0
    wrong = []
    for stem_name, items in stream.items():
        path = KERNELS / f"{stem_name}.bin"
        if not path.exists():
            continue
        ref = {i.off: i for i in agx_decode.decode(realcov.text_section(path))}
        for off, nbytes, text, cls in items:
            ins = ref.get(off)
            if cls is grammar_agreement.NODECODE or ins is None:
                continue
            if len(ins.raw) != nbytes or ins.kind == "preamble":
                continue
            checked += 1
            want = grammar_names.stem(ins.mnemonic, ins.kind)
            got = text.split()[0] if text.split() else ""
            if not grammar_names.covers(got, want, ins.kind):
                wrong.append((hex(off), stem_name, want, got))
    assert checked >= REAL_INSNS, f"only {checked} listing items compared"
    assert not wrong, f"Ghidra printed a name the decoder does not give: {wrong[:10]}"
