#!/usr/bin/env python3
"""Extract code sections from Apple GPU Mach-O (MH_GPU_DYLIB) binaries."""

import struct
import sys
import os

# Only __TEXT carries instructions. Apple's GPU dylibs also name several
# metadata sections "__compute" -- __GPU_METADATA,__compute and friends, all
# FlatBuffers data -- so the test has to be on the segment as well, exactly as
# AppleGpuLoader.isCodeSection does.
CODE_SECTS = {"__compute", "__vertex", "__fragment", "__text", "__visible", "__kernel"}


def is_code(segname, sectname):
    return segname == "__TEXT" and sectname in CODE_SECTS


def sections(path):
    d = open(path, "rb").read()
    (magic,) = struct.unpack_from("<I", d, 0)
    assert magic == 0xFEEDFACF, hex(magic)
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, res = struct.unpack_from(
        "<iiIIIII", d, 4
    )
    off = 32
    out = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", d, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            (nsects,) = struct.unpack_from("<I", d, off + 64)
            so = off + 72
            for _ in range(nsects):
                sn = d[so : so + 16].rstrip(b"\0").decode()
                sgn = d[so + 16 : so + 32].rstrip(b"\0").decode()
                addr, size, offset = struct.unpack_from("<QQI", d, so + 32)
                out.append((sgn, sn, addr, size, offset, d[offset : offset + size]))
                so += 80
        off += cmdsize
    return cputype, cpusubtype, out


if __name__ == "__main__":
    for p in sys.argv[1:]:
        ct, cs, ss = sections(p)
        print(
            f"{os.path.basename(p)}  cputype=0x{ct & 0xFFFFFFFF:x} cpusubtype=0x{cs & 0xFFFFFFFF:x}"
        )
        for sgn, sn, addr, size, offset, _ in ss:
            mark = " *CODE*" if is_code(sgn, sn) else ""
            print(
                f"   {sgn},{sn:<12} addr=0x{addr:x} size={size} off=0x{offset:x}{mark}"
            )
