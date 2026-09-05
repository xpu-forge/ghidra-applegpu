#!/usr/bin/env python3
"""Extract native AGX instruction bytes from a Metal binary archive.

Why this exists rather than reusing scripts/extract_metal_archive.py: that
tool stops one level too early. The outer __TEXT,__compute section of the
AGX slice is not instructions -- it is a NESTED Mach-O object, and the real
code is __TEXT,__text inside it. Diffing the outer section means diffing a
container header, its load commands, and four metadata blobs, with the
instructions buried among them. Those blobs vary with the program (register
counts, statistics), so the diffs look like a restructured program rather
than metadata noise, and read as a plausible result.

Section NAME is not a safe selector here: at the nested level four metadata
sections are also called __compute, in other segments. The reliable test is
segment __TEXT, section __text, with S_ATTR_PURE_INSTRUCTIONS set.

This module fails loudly. Silently returning nothing is what let the problem
above go unnoticed.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

FAT_MAGIC_METAL = 0xCBFEBABE
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_APPLEGPU = 0x1000013
LC_SEGMENT_64 = 0x19
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400


class ExtractError(RuntimeError):
    pass


def _sections(buf: bytes, off: int = 0):
    """Yield (segname, sectname, flags, data) for a 64-bit Mach-O at off."""
    (magic,) = struct.unpack_from("<I", buf, off)
    if magic != MH_MAGIC_64:
        raise ExtractError(f"not a 64-bit Mach-O at 0x{off:x} (magic 0x{magic:08x})")
    (ncmds,) = struct.unpack_from("<I", buf, off + 16)
    p = off + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, p)
        if cmd == LC_SEGMENT_64:
            (nsects,) = struct.unpack_from("<I", buf, p + 64)
            q = p + 72
            for _ in range(nsects):
                # segname comes from the SECTION header (+16), not the segment
                # command. This nested object has a single LC_SEGMENT_64 whose
                # command segname is the empty string, with the real names
                # ("__TEXT", "__GPU_METADATA", ...) carried per section -- so
                # reading it from the command yields '' for all six and the
                # __TEXT test never matches.
                sectname = buf[q : q + 16].rstrip(b"\0").decode("ascii", "replace")
                segname = buf[q + 16 : q + 32].rstrip(b"\0").decode("ascii", "replace")
                # section_64: addr u64 @32, size u64 @40, offset u32 @48,
                # align u32 @52, reloff @56, nreloc @60, flags @64. Reading the
                # size as a u32 pair at +48 yields offset and *align*, which
                # truncated __TEXT,__compute from 1696 bytes to 4.
                (ssize,) = struct.unpack_from("<Q", buf, q + 40)
                (soff,) = struct.unpack_from("<I", buf, q + 48)
                (flags,) = struct.unpack_from("<I", buf, q + 64)
                yield segname, sectname, flags, buf[off + soff : off + soff + ssize]
                q += 80
        p += cmdsize


def _agx_slice(buf: bytes) -> tuple[bytes, int]:
    """Return (buffer, offset) of the APPLEGPU slice of a Metal fat archive."""
    (magic,) = struct.unpack_from(">I", buf, 0)
    if magic != FAT_MAGIC_METAL:
        # already a bare Mach-O
        return buf, 0
    (nfat,) = struct.unpack_from(">I", buf, 4)
    found = []
    for i in range(nfat):
        cputype, _sub, off, size, _align = struct.unpack_from(">IIIII", buf, 8 + i * 20)
        found.append((cputype, off, size))
        if cputype == CPU_TYPE_APPLEGPU:
            return buf, off
    raise ExtractError(
        "no CPU_TYPE_APPLEGPU (0x%x) slice in archive; slices present: %s"
        % (CPU_TYPE_APPLEGPU, ", ".join(f"0x{c:x}" for c, _, _ in found))
    )


def extract_text(path: Path) -> bytes:
    """Native AGX instruction bytes, or raise.

    Descends: fat archive -> APPLEGPU slice -> __TEXT,__compute (a nested
    Mach-O) -> __TEXT,__text with the pure-instructions attribute.

    RETURNS THE FIRST SHADER ONLY. A multi-pipeline archive concatenates one
    nested Mach-O per pipeline inside that same __TEXT,__compute section, and
    this parses the object at its start and stops. That is sufficient for the
    derivation harness, whose probes are single-kernel by construction, and it
    is why a three-kernel archive reports one shader's worth of instructions
    here while AppleGpuLoader -- which scans for every nested header -- reports
    three. If this is ever used on an application's archive, that difference is
    the thing to fix first.
    """
    buf = path.read_bytes()
    buf, off = _agx_slice(buf)

    nested = None
    for seg, sect, flags, data in _sections(buf, off):
        if (seg, sect) == ("__TEXT", "__compute"):
            nested = data
            break
    if nested is None:
        raise ExtractError("no __TEXT,__compute in the APPLEGPU slice")

    if len(nested) < 4 or struct.unpack_from("<I", nested, 0)[0] != MH_MAGIC_64:
        raise ExtractError("__TEXT,__compute is not the expected nested Mach-O")

    for seg, sect, flags, data in _sections(nested, 0):
        if seg == "__TEXT" and sect == "__text" and (flags & S_ATTR_PURE_INSTRUCTIONS):
            if not data:
                raise ExtractError("__TEXT,__text is present but empty")
            if b"BC\xc0\xde" in data[:64]:
                raise ExtractError(
                    "__TEXT,__text contains LLVM bitcode, not native code"
                )
            return data
    have = ", ".join(f"{s}/{n} flags=0x{f:08x}" for s, n, f, _ in _sections(nested, 0))
    raise ExtractError(
        f"no pure-instruction __TEXT,__text in nested object; saw: {have}"
    )


CODE_SECTIONS = ("__compute", "__vertex", "__fragment", "__visible", "__kernel")


def extract_all(path: Path):
    """Every native shader body in an archive, as (section, index, bytes).

    `extract_text` answers the single question the derivation harness asks --
    give me THE shader -- and deliberately returns the first one from
    __TEXT,__compute. Two things it therefore cannot see:

      a multi-pipeline archive concatenates one nested Mach-O per pipeline
      inside the SAME outer section, padded apart, so there are usually several

      a render pipeline puts its code in __TEXT,__vertex and __TEXT,__fragment,
      which __compute never matches at all

    Both were invisible until AppleGpuLoader was taught to walk them, and the
    difference between the two implementations is exactly the gap that let a
    loader bug live behind a green test suite. This is the walk, so the Python
    and the Java can be compared on the same archive.
    """
    buf = path.read_bytes()
    buf, off = _agx_slice(buf)
    out = []
    for seg, sect, _flags, data in _sections(buf, off):
        if seg != "__TEXT" or sect not in CODE_SECTIONS:
            continue
        # Scan for each nested object rather than stepping by the extent its
        # load commands describe: the objects are padded apart, so stepping
        # lands in the padding and finds only the first.
        idx = 0
        pos = 0
        while pos + 32 <= len(data):
            if data[pos : pos + 4] != b"\xcf\xfa\xed\xfe":
                pos += 8
                continue
            found = None
            try:
                for nseg, nsect, nflags, ndata in _sections(data, pos):
                    if (
                        nseg == "__TEXT"
                        and nsect == "__text"
                        and (nflags & S_ATTR_PURE_INSTRUCTIONS)
                        and ndata
                    ):
                        found = ndata
                        break
            except ExtractError:
                found = None
            if found is not None:
                out.append((sect, idx, found))
                idx += 1
            pos += 8
    return out


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    try:
        data = extract_text(Path(sys.argv[1]))
    except ExtractError as e:
        print(f"extract failed: {e}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(data)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
