"""Decode -> re-encode -> demand the original bytes back.

The validation channel this project did not have. Every other scoreboard scores
what the decoder SAID; none of them can see a field it never read, because an
ignored byte costs nothing on any of them. Putting the decoded claims back into
bytes makes each un-modelled bit a located failure, and the located failures
are the output -- see `tools/derive/roundtrip.py` for the full listing.

What is asserted here:

  * the strict encoder is never WRONG. `encode()` either returns the original
    bytes or refuses. It may not return different bytes, ever.
  * `record()` really is the audit boundary: no raw bytes cross it, and the
    encoding is identical whether it starts from an `Insn` or from the dict.
  * the `complete` count -- instructions re-encoded with every bit accounted
    for -- does not fall. This is the ratchet, and it is the one number an
    encoder cannot inflate by claiming less.
  * the set of places where a CLAIMED bit comes back different is exactly the
    four recorded populations. A new entry means a decoder rule and the
    hardware now disagree somewhere they did not before, which is the
    strongest signal this harness produces and must never land quietly.

The thirteen real binaries are checked unconditionally -- they are in the tree
and need no toolchain. The 534-shader corpus needs Metal and a GPU, and skips
cleanly without them, the way the end-to-end tests do.
"""

import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "derive"))

agx_decode = pytest.importorskip("agx_decode")
agx_encode = pytest.importorskip("agx_encode")
roundtrip = pytest.importorskip("roundtrip")
shaderbuild = pytest.importorskip("shaderbuild")


# Instructions whose every bit is placed by an established rule. Only the end
# marker and the threadgroup barrier reach it today: those are the two forms
# agx_decode writes down byte for byte. Raise these as forms are completed;
# never lower them, and note that claiming LESS cannot raise them, which is
# what makes the ratchet meaningful.
COMPLETE_REAL = {"end": 13, "math": 8}
COMPLETE_ALL = {"end": 547, "math": 8}

# Where a bit the encoder CLAIMED came back different -- the decoder and the
# hardware disagreeing, rather than the decoder simply being silent.
#
#   alu byte[0], byte[1], byte[3]  the f32 width tag. `Insn.dest` states "at
#       f32 the field is the register with bit 0 set" and `Insn.srcs` says the
#       same of every source field, so both mask bit 0 away. Twenty class-1
#       (f32) instructions carry it CLEAR -- `11 03 19 04`, destination field
#       0x02; `19 03 2c 12 00 02`, source field 0x12 -- and the mask hides it.
#   alu byte[4]  the two extension bits. `insn_len` derives the length from
#       them, so the length ought to invert back; ARITH_FORM_LEN overrides the
#       length from byte[2] for eleven values, and on `80 04 09 00 1c 81 00 02`
#       (byte[2]=0x09, length 8 by table) byte[4] is 0x1c, whose bit 0 is
#       clear. Length and byte[4] are therefore not in bijection.
MISREAD_REAL = {("alu", 1): 1, ("alu", 3): 2}
# ("alu", 1) rose 1 -> 2 on 2026-09-03, and why matters more than the number.
# Deleting a length entry that masked byte[4]'s extension bits made
# `float sign(a+b)` decode its trailing fadd correctly for the first time --
# `09 00 1c 81 00 02`. The encoder then writes byte[1] as 0x01, because the
# decoder's rule says an f32 operand field is the register with bit 0 SET, and
# the hardware wrote 0x00 for register 0.
#
# So this is not a regression. It is a FOURTH counterexample to a rule already
# recorded as contradicted -- 125 f32 operand fields hold it, 4 do not --
# surfaced by decoding more code correctly. Both `dest` and `srcs` mask bit 0
# off, which is precisely why the derivation never had to choose between the
# width rule and the tag rule. That choice is open and wants its own
# derivation; until it happens the count is pinned honestly, not hidden.
#
# ("alu", 4) fell to 0 in the same change. Kept out of the map rather than
# pinned at 0, so it re-appearing counts as new.
MISREAD_ALL = {("alu", 0): 4, ("alu", 1): 2, ("alu", 3): 15}

# Bits an established rule places, against bits in the stream. The honest model
# coverage, and the second ratchet: unlike `exact` it cannot be raised by
# claiming less, and unlike `complete` it moves for partial progress on a form.
# Lowered deliberately from 13574 on 2026-09-03, and the reason matters more
# than the number. The class-2 family previously claimed byte[4] as its type
# byte at every length; re-derivation showed byte[4] is the extension/flag byte
# on the 8- and 10-byte forms and the condition lives at byte[6], so the encoder
# no longer places byte[4] there. The whole 486-bit corpus-wide drop is in
# minmax (3834 -> 3348) and is a RETRACTED FALSE CLAIM, not lost knowledge.
#
# A decrease is acceptable only with that kind of account. An unexplained fall
# means the decoder understands less than it did, which is what this gate is for.
# Both baselines lowered again on 2026-09-03, and again because the decoder
# stopped answering questions it cannot answer rather than because it got
# worse. feeds_alu is now unestablished for class-3 opcode 7 and for the
# immediate forms: on both, byte[2] bit 5 is set whether or not the result
# feeds another instruction, so reporting it as that flag was wrong 15 times
# in the corpus and 3 times in the real binaries. The encoder refuses those
# instructions, so 68 forms leave both numerator and denominator.
#
# The ratio ROSE, 30.1% -> 30.2%, which is the figure that reflects
# understanding. The absolute count is a ratchet against silent loss, not a
# target; a fall still has to come with an account like this one.
#
# 2026-09-04: the floors move UP, to the value the half-form naming measures.
# They are raised to the measurement rather than left slack, so a later loss
# lands here. The totals are unchanged: a 16-bit class-3 refusal was tried,
# moved them, and was reverted -- see the note in agx_decode.Insn.srcs.
BITS_REAL = (13814, 32400)
# Lowered from 141328 for the same reason as BITS_REAL above: the class-2
# byte[4] claim was retracted, not lost. See that comment.
# Lowered again on 2026-09-03, and again for a reason rather than to make a
# test pass. negate_third is now scoped to the fma opcode rather than to a
# length, so it reports "not established" on nine class-9 forms it used to
# answer for. The encoder refuses those, and their bits leave the numerator
# AND the denominator: 476064 -> 475472 total, 140842 -> 140529 placed. The
# per-instruction figure went UP (alu 67.2% -> 67.4%), which is the number
# that reflects understanding; the absolute count fell because the decoder
# stopped answering questions it cannot answer.
BITS_ALL = (148871, 470736)


@pytest.fixture(scope="module")
def real():
    r = roundtrip.measure(list(roundtrip.real_streams()))
    assert r.streams == 13, f"expected the thirteen M4 binaries, saw {r.streams}"
    return r


@pytest.fixture(scope="module")
def everything():
    if not shaderbuild.toolchain_available():
        pytest.skip("Metal toolchain unavailable")
    with tempfile.TemporaryDirectory() as td:
        streams = list(roundtrip.real_streams()) + list(roundtrip.corpus_streams(td))
        r = roundtrip.measure(streams)
    if r.streams < 500:
        pytest.skip(f"corpus did not build: only {r.streams} streams")
    return r


def _misread(result):
    return {(k, i): c for k, cnt in result.misread.items() for i, c in cnt.items()}


# ---------------------------------------------------------------------------
# The encoder's own contract.
# ---------------------------------------------------------------------------


def test_strict_encode_is_never_wrong():
    """`encode()` returns the original bytes or refuses. Never anything else.

    This is the whole safety property. A strict encoder that emitted a
    plausible byte it could not justify would put false entries into the work
    queue the failure listing generates, which is worse than emitting nothing.
    """
    checked = 0
    for _name, text in roundtrip.real_streams():
        for insn in agx_decode.decode(text):
            checked += 1
            try:
                out = agx_encode.encode(insn)
            except agx_encode.NotEstablished:
                continue
            assert out == insn.raw, f"{insn!r}: strict encode returned {out.hex(' ')}"
    assert checked > 400


def test_strict_encode_refuses_and_names_the_gaps():
    """A refusal has to say WHICH bytes are unaccounted for.

    A bare "not established" is not a work queue. The message is the finding.
    """
    text = next(t for _n, t in roundtrip.real_streams())
    load = next(i for i in agx_decode.decode(text) if i.kind == "load")
    with pytest.raises(agx_encode.NotEstablished) as exc:
        agx_encode.encode(load)
    assert "byte[" in str(exc.value)
    enc = agx_encode.encode_partial(load)
    for i in enc.unmodelled():
        assert f"byte[{i}]" in str(exc.value)


def test_encode_refuses_kinds_with_no_layout():
    """Kinds agx_decode can emit and has derived no layout for.

    Note what `Insn.srcs` does for all four: it falls through to
    `if self.kind != "alu": return ()`, and `()` is this project's signal for
    "established: there are none". For class 6 that directly contradicts
    class6_len's own comment -- "No destination, no sources: neither is
    established". The encoder refuses on the kind rather than trusting that
    `()`, and the contradiction is recorded rather than encoded around.
    """
    for kind in ("tex", "class6", "imgwrite", "cvt"):
        insn = agx_decode.Insn(kind, 64, b"\x00" * 14)
        assert insn.srcs == (), "the srcs=() claim these kinds make has changed"
        with pytest.raises(agx_encode.NotEstablished):
            agx_encode.encode_partial(insn)


def test_encode_refuses_when_the_decoder_says_none():
    """`srcs is None` is the project's own 'not established', and it refuses."""

    class Unestablished:
        kind = "alu"
        off = 64
        raw = b"\x09\x00\x00\x00"

        def __getattr__(self, _name):
            return None

    with pytest.raises(agx_encode.NotEstablished, match="srcs=None"):
        agx_encode.encode_partial(agx_encode.record(Unestablished()))


def test_record_is_the_audit_boundary():
    """No bytes cross into the encoder, and no raw-slice accessors either.

    `dest_field` is `raw[0] >> 3` and `insn_class` is `raw[0] & 0x0f`: raw
    slices wearing a field's name. Admitting either would reconstruct byte[0]
    by construction and hide the width-tag disagreement this file pins above.
    """
    forbidden = {"raw", "dest_field", "insn_class"}
    seen = 0
    for _name, text in roundtrip.real_streams():
        for insn in agx_decode.decode(text):
            rec = agx_encode.record(insn)
            assert not (forbidden & set(rec)), rec.keys()
            for key, value in rec.items():
                assert not isinstance(value, (bytes, bytearray)), key
            try:
                from_insn = agx_encode.encode_partial(insn)
                from_rec = agx_encode.encode_partial(rec)
            except agx_encode.NotEstablished:
                continue
            assert bytes(from_insn.data) == bytes(from_rec.data)
            assert bytes(from_insn.known) == bytes(from_rec.known)
            seen += 1
    assert seen > 400


def test_no_rule_contradicts_another():
    """Two decoder rules may not claim the same bits with different values.

    `minmax_type` reads byte[4] at every length while `srcs` takes the operand
    low bits from byte[6] past six bytes, so the two nearly collide; the
    encoder places each where its own rule says and reports it if they land on
    the same bit disagreeing.
    """
    for _name, text in roundtrip.real_streams():
        for insn in agx_decode.decode(text):
            try:
                enc = agx_encode.encode_partial(insn)
            except agx_encode.NotEstablished:
                continue
            assert not enc.conflicts, f"{insn!r}: {enc.conflicts}"


# ---------------------------------------------------------------------------
# The measurement, over the thirteen real binaries.
# ---------------------------------------------------------------------------


def test_real_binaries_encode_or_refuse(real):
    """Every instruction is accounted for: no crash, no silent skip."""
    assert not real.stalls, real.stalls
    total = sum(real.total.values())
    assert total == 501, f"the real binaries decoded to {total} instructions"
    assert (
        sum(real.exact.values()) + sum(real.refused.values()) + _failed(real) == total
    )


def _failed(result):
    return (
        sum(result.total.values())
        - sum(result.exact.values())
        - sum(result.refused.values())
    )


def test_real_binaries_complete_does_not_regress(real):
    for kind, want in COMPLETE_REAL.items():
        assert real.complete[kind] >= want, (
            f"{kind}: {real.complete[kind]} instructions re-encode with every "
            f"bit accounted for, down from {want}"
        )


def test_real_binaries_bit_coverage_does_not_regress(real):
    placed, total = sum(real.bits_placed.values()), sum(real.bits_total.values())
    assert total == BITS_REAL[1], f"the real binaries changed size: {total} bits"
    assert placed >= BITS_REAL[0], (
        f"{placed} bits placed by an established rule, down from {BITS_REAL[0]}"
    )


def test_real_binaries_have_no_new_misread_field(real):
    _no_new_misreads(_misread(real), MISREAD_REAL, "real binaries")
    assert True, (
        "a bit the encoder claimed came back different somewhere new: the "
        "decoder and the hardware now disagree there"
    )


# ---------------------------------------------------------------------------
# The measurement, over the binaries and the 534-shader corpus together.
# ---------------------------------------------------------------------------


def test_corpus_encodes_or_refuses(everything):
    assert not everything.stalls, everything.stalls
    assert everything.streams >= 547
    assert sum(everything.total.values()) >= 5925


def test_corpus_complete_does_not_regress(everything):
    for kind, want in COMPLETE_ALL.items():
        assert everything.complete[kind] >= want, (
            f"{kind}: {everything.complete[kind]} complete, down from {want}"
        )


def test_corpus_bit_coverage_does_not_regress(everything):
    placed = sum(everything.bits_placed.values())
    total = sum(everything.bits_total.values())
    assert total >= BITS_ALL[1]
    assert placed >= BITS_ALL[0], (
        f"{placed} bits placed by an established rule, down from {BITS_ALL[0]}"
    )


def _no_new_misreads(now, baseline, what):
    """Fail on a NEW misread or a worse one; a decrease is progress.

    Exact equality fails when the decoder stops misreading something, which
    is backwards -- it makes a real improvement look like a regression and
    tempts whoever hits it to re-baseline without reading why. Directional,
    the same way the grammar gates are.
    """
    worse = {
        k: (baseline.get(k, 0), v) for k, v in now.items() if v > baseline.get(k, 0)
    }
    assert not worse, (
        f"{what}: a bit the encoder claims came back different in a new place "
        f"(baseline, now): {worse}. The decoder and the hardware disagree there."
    )
    return {
        k: (baseline[k], now.get(k, 0)) for k in baseline if now.get(k, 0) < baseline[k]
    }


def test_corpus_has_no_new_misread_field(everything):
    _no_new_misreads(_misread(everything), MISREAD_ALL, "corpus")


def test_the_failure_listing_is_populated(everything):
    """The point of the exercise: the failures are the deliverable.

    If this ever empties out, either every field is modelled -- in which case
    `complete` is the whole corpus and the ratchets above will say so -- or the
    encoder stopped claiming anything. The two are told apart by `complete`,
    which is asserted separately.
    """
    ignored = sum(sum(c.values()) for c in everything.unclaimed.values())
    assert ignored > 0
    for kind in ("load", "store", "math", "minmax", "unary"):
        assert everything.unclaimed[kind], f"{kind} reports no ignored fields"


# ---------------------------------------------------------------------------
# The class-7 width marker, checked against Apple's own bytes.
# ---------------------------------------------------------------------------

# Each row is (operation, the f32 encoding, the f16 encoding), both taken from
# a single-instruction body the Metal compiler produced. They differ in
# byte[6..7] -- b0 40 against ac 60 -- and in nothing that selects the
# operation, which is what MATH_UNARY_WIDTH claims.
WIDTH_PAIRS = (
    ("rint", "2f0056000200b0400000", "2f0056020204ac600000"),
    ("floor", "2f0056000200b0400200", "2f0056020204ac600200"),
    ("ceil", "2f0056000200b0400400", "2f0056020204ac600400"),
    ("trunc", "2f0056000200b0400600", "2f0056020204ac600600"),
    ("rsqrt", "af0156000200b0400000", "af0156020204ac600000"),
    ("exp2", "af0256000200b0400000", "af0256020204ac600000"),
    ("log2", "2f0256000200b0400000", "2f0256020204ac600000"),
)


def _encoded(hexstr):
    raw = bytes.fromhex(hexstr)
    insn = list(agx_decode.decode(raw, start=0))[0]
    enc = agx_encode.encode_partial(insn)
    placed = sum(bin(k).count("1") for k in enc.known)
    data = bytes(enc.data)
    misread = sum(
        bin((data[i] ^ raw[i]) & enc.known[i]).count("1") for i in range(len(raw))
    )
    return insn.mnemonic, insn.math_unary_width, placed, misread


@pytest.mark.parametrize("op,f32,f16", WIDTH_PAIRS)
def test_half_and_float_are_the_same_instruction_twice(op, f32, f16):
    """Needs no toolchain: the bytes are compiler output, recorded above.

    The claim under test is not "the decoder emits a name". It is that the
    two encodings are one operation at two widths, and the way to fail that
    honestly is to encode BOTH and see whether the modelled bits agree. If
    byte[6..7] were part of the operation rather than a width marker, the half
    form would carry fewer placed bits than its float twin -- the encoder
    would have no rule for it -- or the bits it did place would come back
    wrong against Apple's output.
    """
    n32, w32, placed32, mis32 = _encoded(f32)
    n16, w16, placed16, mis16 = _encoded(f16)

    assert (w32, w16) == ("f32", "f16")
    assert n32 == op, f"f32 form is named {n32!r}, expected {op!r}"
    assert n16 == f"{op}.f16", f"f16 form is named {n16!r}, expected {op}.f16"

    # Symmetry: the same rule reaches both, so it places the same bits.
    assert placed32 == placed16, (
        f"{op}: the encoder places {placed32} bits at f32 and {placed16} at "
        "f16. One width is modelled better than the other, so byte[6..7] is "
        "not being treated as a pure width marker."
    )
    # And every bit it claims is Apple's.
    assert (mis32, mis16) == (0, 0), (
        f"{op}: the encoder claimed a bit that comes back different -- "
        f"{mis32} wrong at f32, {mis16} at f16"
    )


def test_the_unnamed_reciprocal_stays_unnamed():
    """1.0/a shares byte[6] with the marker and is deliberately excluded.

    Its byte[6..7] is 10 48 at float and 10 46 at half: byte[6] agrees with
    neither marker and byte[7] disagrees between the widths, so it is a
    different sub-form. Pinned because widening MATH_UNARY_WIDTH to admit it
    is the obvious next move and the evidence does not support it.
    """
    name, width, _placed, _mis = _encoded("af005600020010482000")
    assert width is None
    assert "?" in name, f"the reciprocal is named {name!r} on evidence it lacks"
