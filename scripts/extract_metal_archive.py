#!/usr/bin/env python3
"""
Extract native GPU code from Metal Binary Archives.

Metal Binary Archives (magic 0xCBFEBABE) are fat binaries wrapping
Mach-O GPU dylibs. This tool extracts the native code sections
(__TEXT,__compute, __TEXT,__vertex, __TEXT,__fragment, __TEXT,__text).

Usage:
    python3 extract_metal_archive.py <archive.metallib> [output_dir]
"""

import sys
import os
import struct

FAT_MAGIC = 0xCAFEBABE
METAL_FAT_MAGIC = 0xCBFEBABE
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_APPLEGPU = 0x1000013
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02

CODE_SECTIONS = {b"__text", b"__compute", b"__vertex", b"__fragment"}


def read_cstring(data, offset, maxlen=16):
    """Read a null-terminated string from data."""
    end = data.find(b"\x00", offset, offset + maxlen)
    if end < 0:
        end = offset + maxlen
    return data[offset:end]


def extract_macho(data, base_offset, output_dir, slice_idx):
    """Extract code sections from a Mach-O GPU dylib."""
    magic = struct.unpack_from("<I", data, base_offset)[0]
    if magic != MH_MAGIC_64:
        print(
            f"  Warning: slice {slice_idx} is not Mach-O 64-bit (magic=0x{magic:08X})"
        )
        return []

    cputype = struct.unpack_from("<I", data, base_offset + 4)[0]
    ncmds = struct.unpack_from("<I", data, base_offset + 16)[0]

    print(f"  Mach-O: cputype=0x{cputype:X}, {ncmds} load commands")

    extracted = []
    cmd_offset = base_offset + 32  # sizeof(mach_header_64)

    for i in range(ncmds):
        cmd = struct.unpack_from("<I", data, cmd_offset)[0]
        cmdsize = struct.unpack_from("<I", data, cmd_offset + 4)[0]

        if cmd == LC_SEGMENT_64:
            read_cstring(data, cmd_offset + 8, 16)  # segname (for debugging)
            nsects = struct.unpack_from("<I", data, cmd_offset + 64)[0]

            sect_offset = cmd_offset + 72
            for s in range(nsects):
                sectname = read_cstring(data, sect_offset, 16)

                if sectname in CODE_SECTIONS:
                    struct.unpack_from("<Q", data, sect_offset + 32)[0]  # sect_addr
                    sect_size = struct.unpack_from("<Q", data, sect_offset + 40)[0]
                    sect_fileoff = struct.unpack_from("<I", data, sect_offset + 48)[0]

                    actual_offset = base_offset + sect_fileoff
                    code = data[actual_offset : actual_offset + sect_size]

                    outname = f"slice{slice_idx}_{sectname.decode('ascii', errors='replace')}.bin"
                    outpath = os.path.join(output_dir, outname)

                    with open(outpath, "wb") as f:
                        f.write(code)

                    print(
                        f"    Extracted {sectname.decode()}: {sect_size} bytes -> {outpath}"
                    )
                    extracted.append(outpath)

                sect_offset += 80  # sizeof(section_64)

        elif cmd == LC_SYMTAB:
            struct.unpack_from("<I", data, cmd_offset + 8)[0]  # symoff
            nsyms = struct.unpack_from("<I", data, cmd_offset + 12)[0]
            struct.unpack_from("<I", data, cmd_offset + 16)[0]  # stroff
            print(f"    Symbol table: {nsyms} symbols")

        cmd_offset += cmdsize

    return extracted


def extract_archive(filepath, output_dir):
    """Extract all GPU code sections from a Metal Binary Archive."""
    with open(filepath, "rb") as f:
        data = f.read()

    if len(data) < 8:
        print("Error: file too small")
        return

    magic = struct.unpack_from(">I", data, 0)[0]

    if magic == METAL_FAT_MAGIC or magic == FAT_MAGIC:
        nfat = struct.unpack_from(">I", data, 4)[0]
        print(f"Fat binary: {nfat} architecture slice(s)")

        for i in range(nfat):
            base = 8 + i * 20
            cputype = struct.unpack_from(">I", data, base)[0]
            cpusubtype = struct.unpack_from(">I", data, base + 4)[0]
            offset = struct.unpack_from(">I", data, base + 8)[0]
            size = struct.unpack_from(">I", data, base + 12)[0]

            print(
                f"\nSlice {i}: cputype=0x{cputype:X} subtype=0x{cpusubtype:X} "
                f"offset=0x{offset:X} size=0x{size:X}"
            )

            extract_macho(data, offset, output_dir, i)

    elif struct.unpack_from("<I", data, 0)[0] == MH_MAGIC_64:
        print("Standalone Mach-O GPU dylib")
        extract_macho(data, 0, output_dir, 0)

    else:
        print(f"Unknown format (magic=0x{magic:08X})")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    filepath = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "."
    os.makedirs(output_dir, exist_ok=True)

    extract_archive(filepath, output_dir)
