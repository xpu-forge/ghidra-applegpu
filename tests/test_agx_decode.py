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
        for b0, expect in ((0x09, 0x00), (0x29, 0x04), (0x39, 0x06),
                           (0x49, 0x08), (0x59, 0x0A), (0x69, 0x0C)):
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
        assert agx_decode.insn_len(bytes.fromhex("090b1901") + b"\xe7" + b"\x00" * 13, 0) == 4
