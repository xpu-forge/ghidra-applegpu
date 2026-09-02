"""Regression tests for the AGX instruction decoder.

Each case encodes a real defect that produced plausible-looking wrong output
rather than an error. Half precision is over-represented here on purpose: a
float-only rule applied to half code yields register names that are wrong and
never raises, which is the failure mode the surrounding work exists to avoid.

Byte sequences are real -- taken from Metal-compiled M4 Max shaders whose
structure is known, with the expected values established independently by the
store's source field or by which register a later instruction reads.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "derive"))
import agx_decode  # noqa: E402


def alu(hexstr):
    return agx_decode.Insn("alu", 0, bytes.fromhex(hexstr.replace(" ", "")))


class TestDestinationField:
    """byte[0] = (destination field << 3) | class, not (byte[0] >> 4) * 2."""

    def test_float_destinations(self):
        # Ground truth: the store's source field for each of these builds.
        for b0, expect in (
            (0x09, 0x00),
            (0x29, 0x04),
            (0x39, 0x06),
            (0x49, 0x08),
            (0x59, 0x0A),
            (0x69, 0x0C),
        ):
            i = alu(f"{b0:02x} 05 1c 01 00 c0")
            assert i.dest == expect, f"byte[0]={b0:#04x}"

    def test_half_destinations_are_not_collapsed(self):
        """0x10 and 0x18 are registers 2 and 3, not both 2.

        The superseded rule (byte[0] >> 4) * 2 gives 2 for both, halving the
        register space silently. In half (a+b)*(c+d) the third instruction
        reads 03 and 02 -- the two temporaries -- so they are distinct.
        """
        assert alu("10 03 1c 02 00 c0").dest == 2
        assert alu("18 04 3c 03 00 c0").dest == 3
        assert alu("28 06 3c 05 00 20").dest == 5

    def test_superseded_rule_would_disagree_at_half(self):
        """Guards the reason this changed, not just the result."""
        for h in ("18 04 3c 03 00 c0", "28 06 3c 05 00 20"):
            i = alu(h)
            assert i.dest != (i.raw[0] >> 4) * 2


class TestWidthAndSources:
    def test_width_from_low_three_bits_not_the_nibble(self):
        """0x18 & 0x0f is 8, which is not a class; 0x18 & 0x07 is 0, which is.

        Reading the class from the nibble made every chained half build fail to
        decode at the first instruction.
        """
        assert alu("10 03 1c 02 00 c0").width == "f16"
        assert alu("18 04 3c 03 00 c0").width == "f16"
        assert alu("09 05 1c 01 00 c0").width == "f32"
        assert alu("29 07 3c 05 00 20").width == "f32"

    def test_float_sources_carry_a_width_tag(self):
        # loads wrote 00 and 04; sources are those fields with bit 0 set.
        assert [s for s, _ in alu("09 05 1c 01 00 c0").srcs] == [0x04, 0x00]

    def test_half_sources_do_not(self):
        """At f16 the field IS the register and may be odd.

        Masking with 0x7e here would report register 2 for source 03.
        """
        assert [s for s, _ in alu("10 03 1c 02 00 c0").srcs] == [0x03, 0x02]
        assert [s for s, _ in alu("18 04 3c 03 00 c0").srcs] == [0x04, 0x03]


class TestFraming:
    def test_half_preamble_is_recognised(self):
        """The preamble is `?? a0 10 06`; its first byte tracks width.

        Matching the whole word as 1ca01006 made half builds raise at offset
        64, before anything interesting was reached.
        """
        assert 0x0C in agx_decode.PREAMBLE_FIRST
        assert 0x1C in agx_decode.PREAMBLE_FIRST

    def test_four_byte_form_allows_the_feeds_alu_bit(self):
        """0x19 and 0x39 are the same form; bit 5 means what it means elsewhere.

        Matching byte[2] == 0x19 exactly missed every chained occurrence and
        raised "form not established" on a form that was.
        """
        body = bytes.fromhex("09 0b 39 01".replace(" ", "")) + b"\xe7" + b"\x00" * 13
        assert agx_decode.insn_len(body, 0) == 4
        assert (
            agx_decode.insn_len(bytes.fromhex("090b1901") + b"\xe7" + b"\x00" * 13, 0)
            == 4
        )


class TestModifierBlock:
    """byte[4] bit 1 means a fixed 4-byte modifier block follows the base form.

    This replaced an UnresolvedLength that treated the 10-vs-12 split as an
    opcode-dependent length -- which would be an odd thing for an ISA to do,
    and was the wrong reading. The base is opcode-dependent (fma 8, fadd and
    fmul 6, already known) and the block is a constant 4; multiply alone
    carries two further bytes, always zero.
    """

    def test_add_takes_base_six_plus_four(self):
        # fabs(a) + b
        b = bytes.fromhex("09051c010200008002 00".replace(" ", ""))
        assert agx_decode.insn_len(b, 0) == 10

    def test_fma_takes_base_eight_plus_four(self):
        # (fabs(a)*b) + c
        b = bytes.fromhex("09051e0183080200008002 00".replace(" ", ""))
        assert agx_decode.insn_len(b, 0) == 12

    def test_multiply_takes_two_further_bytes(self):
        # fabs(a) * b -- same block as the add, plus 00 00
        b = bytes.fromhex("09051d010200008002000000".replace(" ", ""))
        assert agx_decode.insn_len(b, 0) == 12
        assert b[10:12] == b"\x00\x00"

    def test_half_multiply_does_not(self):
        """Half never emits the 12-byte form; its modified multiply is 10."""
        b = bytes.fromhex("10031d020200008002 00".replace(" ", ""))
        assert agx_decode.insn_len(b, 0) == 10

    def test_unmodified_forms_are_unchanged(self):
        assert agx_decode.insn_len(bytes.fromhex("09051c0100c0"), 0) == 6
        assert agx_decode.insn_len(bytes.fromhex("09051d0100c0"), 0) == 6
        assert agx_decode.insn_len(bytes.fromhex("09051e01810802c0"), 0) == 8


class TestMathClass:
    """Class 0xf -- floor/ceil/trunc/rint/exp2/log2/rsqrt.

    This class does NOT follow byte[0] = (dest << 3) | class: its destination
    is in byte[3] and its single source in byte[5], doubled. Assuming the
    arithmetic layout here would have reported register 4 for float floor(a),
    which stores from register 0.
    """

    def math(self, hexstr):
        return agx_decode.Insn("math", 0, bytes.fromhex(hexstr.replace(" ", "")))

    def test_destination_is_byte_three(self):
        assert self.math("2f 00 56 00 02 00 b0 40 02 00").dest == 0x00
        assert self.math("2f 00 54 08 03 0c b0 40 02 00").dest == 0x08

    def test_source_is_byte_five_halved(self):
        """byte[5] read 00, 08, 0c and 14 for source fields 00, 04, 06 and 0a."""
        assert [s for s, _ in self.math("2f 00 54 08 03 0c b0 40 02 00").srcs] == [0x06]
        assert [s for s, _ in self.math("2f 00 56 00 02 00 b0 40 02 00").srcs] == [0x00]

    def test_rounding_mode_selector(self):
        for sel, name in (
            (0x00, "rint"),
            (0x02, "floor"),
            (0x04, "ceil"),
            (0x06, "trunc"),
        ):
            i = self.math(f"2f 00 56 00 02 00 b0 40 {sel:02x} 00")
            assert i.mnemonic == name, f"selector {sel:#04x}"

    def test_operation_family(self):
        assert self.math("af 01 56 00 02 00 b0 40 00 00").mnemonic == "rsqrt"
        assert self.math("af 02 56 00 02 00 b0 40 00 00").mnemonic == "exp2"
        assert self.math("2f 02 56 00 02 00 b0 40 00 00").mnemonic == "log2"

    def test_reciprocal_subform_is_not_named(self):
        """1.0f/a has different byte[6..7], so it is a different sub-form.

        Naming it from the rounding family's table would be an invention.
        """
        assert self.math("af 00 56 00 02 00 10 48 20 00").mnemonic.startswith("math?")


class TestClassDispatch:
    """Every class dispatches on the LOW THREE BITS, not the low nibble.

    Bits 3 and up are the destination field, so the same instruction at a
    different destination presents a different nibble. Dispatching on the
    nibble recognised only whichever destination happened to be measured first.
    """

    def test_minmax_at_several_destinations(self):
        for b0 in (0x02, 0x0A, 0x12, 0x1A, 0x2A):
            assert agx_decode.classify(b0)[0] == "minmax", f"{b0:#04x}"

    def test_unary_at_several_destinations(self):
        for b0 in (0x03, 0x0B, 0x13, 0x2B):
            assert agx_decode.classify(b0)[0] == "unary", f"{b0:#04x}"

    def test_arith_widths(self):
        for b0 in (0x09, 0x29, 0x39, 0x49, 0x59, 0x69):
            assert agx_decode.classify(b0) == ("alu", "f32"), f"{b0:#04x}"
        for b0 in (0x10, 0x18, 0x28, 0x30):
            assert agx_decode.classify(b0) == ("alu", "f16"), f"{b0:#04x}"


class TestMathLengthIsNotByteSeven:
    """Class 0x7 length is not determined by byte[6..7].

    convert   a7 07 56 00 02 00 ac 60          -> 8
    half ceil 2f 00 54 02 02 04 ac 60 04 00    -> 10

    Same `ac 60`, different lengths. A byte[7] bit-5 rule was tried on the
    convert case alone and cost 20 points of corpus coverage by mis-sizing
    every rounding form.
    """

    def test_convert_is_eight(self):
        assert agx_decode.insn_len(bytes.fromhex("a70756000200ac60"), 0) == 8

    def test_rounding_is_ten_despite_the_same_byte_seven(self):
        assert agx_decode.insn_len(bytes.fromhex("2f0054020204ac600400"), 0) == 10


class TestArithmeticLengthBits:
    """byte[4]'s low two bits are independent length extensions.

    An earlier rule keyed on byte[4] being ZERO, which is right for every float
    form measured at the time and wrong for half.
    """

    def test_bit_four_is_not_length_bearing(self):
        """half saturate(a)+b is 6 bytes with byte[4]=0x10.

        The zero test predicts 8 and mis-tiles everything after it.
        """
        assert agx_decode.insn_len(bytes.fromhex("10031c0210c0"), 0) == 6

    def test_bit_zero_adds_two(self):
        assert (
            agx_decode.insn_len(bytes.fromhex("09051c010108 0280".replace(" ", "")), 0)
            == 8
        )
        assert (
            agx_decode.insn_len(bytes.fromhex("10021c800102 0082".replace(" ", "")), 0)
            == 8
        )

    def test_bit_zero_does_not_apply_to_fma(self):
        """fma's base is already 8; byte[4]=0x81 does not make it 10."""
        assert agx_decode.insn_len(bytes.fromhex("09051e01810802c0"), 0) == 8
