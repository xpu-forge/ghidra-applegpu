"""Regression tests for the AGX native-code extractor.

Each of these encodes a real bug that produced plausible-looking wrong output
rather than an error, which is the failure mode this whole harness exists to
avoid.
"""

import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "derive"))
import agx_extract  # noqa: E402


def _macho(sections):
    """Build a 64-bit Mach-O whose LC_SEGMENT_64 carries an EMPTY segname and
    whose real segment names live per-section -- the shape Apple emits for the
    nested object, and the shape that defeated reading segname from the
    segment command."""
    n = len(sections)
    cmdsize = 72 + 80 * n
    off = 32 + cmdsize
    hdrs = b""
    data = b""
    for name, seg, flags, d in sections:
        hdrs += (
            name.ljust(16, b"\0")
            + seg.ljust(16, b"\0")
            + struct.pack("<QQ", 0, len(d))
            + struct.pack("<IIIIIIII", off, 0, 0, 0, flags, 0, 0, 0)
        )
        data += d
        off += len(d)
    seg = (
        struct.pack("<II", 0x19, cmdsize)
        + b"\0" * 16
        + struct.pack("<QQQQ", 0, 0, 0, 0)
        + struct.pack("<iiII", 0, 0, n, 0)
    )
    return (
        struct.pack("<IiiIIII", 0xFEEDFACF, 0x1000013, 0, 1, 1, cmdsize, 0)
        + b"\0" * 4
        + seg
        + hdrs
        + data
    )


def test_segname_comes_from_the_section_header():
    """Reading segname from the segment command yields '' for every section,
    so the __TEXT test never matches and extraction fails on valid input."""
    mach = _macho(
        [
            (b"__text", b"__TEXT", 0x80000400, b"\x01\x02\x03\x04"),
            (b"__compute", b"__GPU_METADATA", 0, b"\xaa" * 8),
        ]
    )
    got = list(agx_extract._sections(mach, 0))
    assert [s for s, _, _, _ in got] == ["__TEXT", "__GPU_METADATA"]


def test_section_size_is_a_u64_at_offset_40():
    """size is a u64 at +40; +48 and +52 are offset and align. Reading a u32
    pair at +48 returns the alignment as the size, which truncated a
    1696-byte section to 4 bytes."""
    payload = b"\x11" * 300
    mach = _macho([(b"__text", b"__TEXT", 0x80000400, payload)])
    _, _, _, data = next(iter(agx_extract._sections(mach, 0)))
    assert len(data) == 300
    assert data == payload


def test_metadata_sections_share_the_compute_name():
    """Four metadata sections are also called __compute, so selecting on
    section name alone picks up serialised metadata as if it were code."""
    mach = _macho(
        [
            (b"__compute", b"__GPU_METADATA", 0, b"\xaa" * 8),
            (b"__compute", b"__GPU_LD_MD", 0, b"\xbb" * 4),
            (b"__text", b"__TEXT", 0x80000400, b"\xcc" * 16),
        ]
    )
    named = [(s, n) for s, n, _, _ in agx_extract._sections(mach, 0)]
    assert named.count(("__GPU_METADATA", "__compute")) == 1
    instr = [
        d
        for s, n, f, d in agx_extract._sections(mach, 0)
        if s == "__TEXT" and n == "__text" and f & 0x80000000
    ]
    assert instr == [b"\xcc" * 16]


def test_missing_appegpu_slice_raises_rather_than_returning_empty():
    """Silently returning nothing is how the original defect went unnoticed."""
    fat = struct.pack(">II", 0xCBFEBABE, 1) + struct.pack(
        ">IIIII", 0x1000017, 0, 28, 4, 0
    )
    with pytest.raises(agx_extract.ExtractError):
        agx_extract._agx_slice(fat)
