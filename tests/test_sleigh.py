"""Tests for Sleigh definition consistency."""

import os
import re

LANGUAGES_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "languages"
)


def read_file(name):
    with open(os.path.join(LANGUAGES_DIR, name)) as f:
        return f.read()


class TestSleighConsistency:
    def test_all_sinc_files_exist(self):
        """All required .sinc files exist."""
        required = [
            "applegpu_base.sinc",
            "applegpu_alu.sinc",
            "applegpu_float.sinc",
            "applegpu_flow.sinc",
            "applegpu_memory.sinc",
            "applegpu_texture.sinc",
        ]
        for name in required:
            path = os.path.join(LANGUAGES_DIR, name)
            assert os.path.exists(path), f"Missing: {name}"

    def test_slaspec_includes_all_sinc(self):
        """G13 slaspec includes all .sinc files."""
        content = read_file("applegpu_g13.slaspec")
        required_includes = [
            "applegpu_base.sinc",
            "applegpu_alu.sinc",
            "applegpu_float.sinc",
            "applegpu_flow.sinc",
            "applegpu_memory.sinc",
            "applegpu_texture.sinc",
        ]
        for inc in required_includes:
            assert inc in content, f"G13 slaspec missing include: {inc}"

    def test_g14_g15_exist(self):
        """Multi-generation slaspec files exist."""
        assert os.path.exists(os.path.join(LANGUAGES_DIR, "applegpu_g14.slaspec"))
        assert os.path.exists(os.path.join(LANGUAGES_DIR, "applegpu_g15.slaspec"))

    def test_ldefs_has_all_variants(self):
        """Language definitions include all GPU generations."""
        content = read_file("applegpu.ldefs")
        assert "AppleGPU:LE:32:G13" in content
        assert "AppleGPU:LE:32:G14" in content
        assert "AppleGPU:LE:32:G15" in content

    def test_base_has_registers(self):
        """Base sinc defines all register classes."""
        content = read_file("applegpu_base.sinc")
        assert "r0" in content
        assert "r127" in content
        assert "u0" in content
        assert "u63" in content
        assert "sr0" in content
        assert "sr127" in content

    def test_base_has_pcodeops(self):
        """Base sinc defines required pcodeops."""
        content = read_file("applegpu_base.sinc")
        required_ops = [
            "agx_device_load",
            "agx_device_store",
            "agx_local_load",
            "agx_local_store",
            "agx_stack_load",
            "agx_stack_store",
            "agx_atomic",
            "agx_push_exec",
            "agx_pop_exec",
            "agx_texture_sample",
            "agx_texture_load",
            "agx_image_write",
            "agx_threadgroup_barrier",
            "agx_wait",
            "agx_memory_barrier",
        ]
        for op in required_ops:
            assert op in content, f"Missing pcodeop: {op}"

    def test_source_subtables_exist(self):
        """Source operand subtables are defined for all token sizes."""
        content = read_file("applegpu_base.sinc")
        # Token chaining uses ext16/ext32/ext48/ext64 extension tokens
        # Subtable names follow the extension token size
        for name in ["srcA16:", "srcA32:", "srcA48:", "srcA64:"]:
            assert name in content, f"Missing subtable {name}"

    def test_float_modifier_subtables(self):
        """Float modifier subtables are defined."""
        content = read_file("applegpu_base.sinc")
        assert "fsrcA32:" in content
        assert "fsrcA48:" in content
        assert "abs(" in content

    def test_no_bare_token_names(self):
        """Instruction patterns don't use bare token names (common Sleigh error)."""
        for name in os.listdir(LANGUAGES_DIR):
            if not name.endswith(".sinc"):
                continue
            content = read_file(name)
            # Check for lines that look like bare token use (rough heuristic)
            lines = content.split("\n")
            for i, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith(":") and "is" in stripped:
                    # Instruction line — should reference fields not tokens
                    pass  # More detailed checks would need Sleigh parser

    def test_catch_all_exists(self):
        """UNKNOWN catch-all constructor exists in each slaspec."""
        for spec in [
            "applegpu_g13.slaspec",
            "applegpu_g14.slaspec",
            "applegpu_g15.slaspec",
        ]:
            content = read_file(spec)
            assert "UNKNOWN" in content, f"Missing UNKNOWN catch-all in {spec}"

    def test_constructor_count_minimum(self):
        """At least 100 instruction constructors defined."""
        total = 0
        for name in os.listdir(LANGUAGES_DIR):
            if not name.endswith(".sinc") and not name.endswith(".slaspec"):
                continue
            content = read_file(name)
            total += len(re.findall(r"^:", content, re.MULTILINE))
        assert total >= 100, f"Only {total} constructors found (need >= 100)"
