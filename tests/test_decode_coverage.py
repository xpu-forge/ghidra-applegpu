"""Tests for the decode coverage tool."""

import os
import sys
import struct
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from decode_coverage import get_instr_length, analyze_file, KNOWN_OPCODES, KNOWN_OP16


def make_binary(instructions):
    """Create a binary from a list of 2-byte words."""
    return b"".join(struct.pack("<H", w) for w in instructions)


class TestGetInstrLength:
    def test_stop(self):
        data = make_binary([0x0088])
        name, length, known = get_instr_length(data, 0)
        assert name == "stop"
        assert length == 2
        assert known is True

    def test_nop(self):
        data = make_binary([0x0000])
        name, length, known = get_instr_length(data, 0)
        assert name == "nop"
        assert length == 2
        assert known is True

    def test_trap(self):
        data = make_binary([0x0008])
        name, length, known = get_instr_length(data, 0)
        assert name == "trap"
        assert length == 2
        assert known is True

    def test_wait(self):
        data = make_binary([0x0038])
        name, length, known = get_instr_length(data, 0)
        assert name == "wait"
        assert length == 2
        assert known is True

    def test_threadgroup_barrier(self):
        data = make_binary([0x0068])
        name, length, known = get_instr_length(data, 0)
        assert name == "threadgroup_barrier"
        assert length == 2
        assert known is True

    def test_get_sr(self):
        data = make_binary([0x0072, 0x0000])
        name, length, known = get_instr_length(data, 0)
        assert name == "get_sr"
        assert known is True

    def test_unknown_opcode(self):
        data = make_binary([0x00FF])
        name, length, known = get_instr_length(data, 0)
        assert known is False
        assert "unknown" in name

    def test_known_opcodes_complete(self):
        """Verify all documented opcodes are in the table."""
        required = [
            0x00,
            0x05,
            0x08,
            0x0A,
            0x0E,
            0x12,
            0x14,
            0x15,
            0x1A,
            0x1E,
            0x2A,
            0x31,
            0x35,
            0x38,
            0x3A,
            0x3E,
            0x42,
            0x45,
            0x49,
            0x52,
            0x62,
            0x65,
            0x69,
            0x71,
            0x72,
            0x7E,
            0x88,
            0xB5,
            0xC5,
            0xF1,
            0xF5,
        ]
        for opc in required:
            assert opc in KNOWN_OPCODES, f"Missing opcode 0x{opc:02X}"

    def test_known_op16_complete(self):
        """Verify 16-bit opcodes are in the table."""
        assert 0x0068 in KNOWN_OP16
        assert 0xC000 in KNOWN_OP16
        assert 0xC010 in KNOWN_OP16
        assert 0xC020 in KNOWN_OP16


class TestAnalyzeFile:
    def test_simple_binary(self):
        """Test analysis of a simple binary with known instructions."""
        # get_sr (4 bytes) + stop (2 bytes)
        data = make_binary([0x0072, 0x0030, 0x0088])
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(data)
            f.flush()
            try:
                decoded, unknown, total = analyze_file(f.name)
                assert total > 0
                assert "get_sr" in decoded or "stop" in decoded
            finally:
                os.unlink(f.name)

    def test_empty_binary(self):
        """Test that empty binary doesn't crash."""
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(b"")
            f.flush()
            try:
                decoded, unknown, total = analyze_file(f.name)
                assert total == 0
            finally:
                os.unlink(f.name)
