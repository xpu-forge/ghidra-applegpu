"""Tests for the Metal Binary Archive extraction tool."""
import os
import sys
import struct
import tempfile
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))


class TestMagicDetection:
    def test_metal_fat_magic(self):
        """Test Metal Binary Archive magic detection."""
        from extract_metal_archive import METAL_FAT_MAGIC, MH_MAGIC_64
        assert METAL_FAT_MAGIC == 0xCBFEBABE
        assert MH_MAGIC_64 == 0xFEEDFACF

    def test_read_cstring(self):
        """Test null-terminated string reading."""
        from extract_metal_archive import read_cstring
        data = b"__compute\x00\x00\x00\x00\x00\x00\x00"
        result = read_cstring(data, 0, 16)
        assert result == b"__compute"

    def test_read_cstring_full(self):
        """Test string reading at max length."""
        from extract_metal_archive import read_cstring
        data = b"0123456789abcdef"
        result = read_cstring(data, 0, 16)
        assert len(result) == 16
