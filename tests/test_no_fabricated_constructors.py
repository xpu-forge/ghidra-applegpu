"""Guards against re-introducing constructors that no reference supports.

Every check here corresponds to a defect found by the operand-level audit in
docs/VALIDATION.md. They are cheap string checks on the grammar sources rather
than decode tests, because their point is to catch a *re-introduction* early --
the decode consequences are measured separately by scripts/validation/.
"""

import os

LANGUAGES_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "languages"
)
SRC_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "src",
    "main",
    "java",
    "applegpu",
)


def _all_grammar_text():
    out = []
    for name in sorted(os.listdir(LANGUAGES_DIR)):
        if name.endswith((".sinc", ".slaspec")):
            with open(os.path.join(LANGUAGES_DIR, name)) as f:
                out.append((name, f.read()))
    return out


class TestNoFabricatedConstructors:
    def test_no_g16_unk_placeholders(self):
        """No `g16_unkXX` constructors.

        These were named from byte patterns seen in M4 binaries, with lengths
        guessed from how often each appeared and empty semantic bodies. Several
        shadowed real reference encodings, and they drove the UNKNOWN rate on
        real shader code from 61% down to 3%, which looked like coverage and
        was not.
        """
        for name, text in _all_grammar_text():
            assert "g16_unk" not in text, (
                f"{name} re-introduces a g16_unkXX placeholder"
            )

    def test_no_mov_reg_at_0xd2(self):
        """No move at opcode 0xD2.

        Bits 0..6 of 0xD2 are 0x52, the integer compare-and-push-exec family,
        and bit 7 is part of its condition code. A constructor here shadows
        if_icmp / else_icmp / while_icmp.
        """
        for name, text in _all_grammar_text():
            assert "opc8=0xD2" not in text, f"{name} claims opcode 0xD2"

    def test_no_self_declared_unvalidated_encodings(self):
        """No constructor carries an UNVALIDATED marker.

        The marker used to sit above opcode assignments that were chosen rather
        than derived. A decoder's guesses are invisible to whoever reads its
        output, so the rule is to withdraw them, not to label them.
        """
        for name, text in _all_grammar_text():
            assert "UNVALIDATED:" not in text, f"{name} carries an UNVALIDATED encoding"

    def test_agx2_grammar_has_no_bit_pinning_tautology(self):
        """`wN_0_0=wN_0_0` is not a tautology in SLEIGH.

        The right-hand side of a pattern equality is evaluated as a constant,
        and a bare field name there evaluates to zero -- so the idiom pins that
        bit to 0 instead of consuming the token unconstrained.
        """
        with open(os.path.join(LANGUAGES_DIR, "applegpu_agx2.sinc")) as f:
            text = f.read()
        assert "_0_0=w" not in text


class TestLoaderCodeSections:
    def test_code_section_test_is_segment_qualified(self):
        """`__compute` alone does not mean code.

        Apple's GPU dylibs put FlatBuffers metadata in __GPU_METADATA,__compute
        and three sibling sections. Matching on the section name alone maps all
        of them executable; across test/kernels that is about twice as many
        bytes as the real code.
        """
        with open(os.path.join(SRC_DIR, "AppleGpuLoader.java")) as f:
            text = f.read()
        assert "isCodeSection(String segname, String name)" in text
        assert '"__TEXT".equals(segname.trim())' in text
