#!/usr/bin/env python3
"""
Analyze texture operations in Apple GPU binaries.

Reports texture_sample, texture_load, image_write operations
with dimension, LOD mode, and format information.

Usage:
    python3 texture_analysis.py <shader.bin>
"""

import sys
import struct
from collections import Counter

TEX_OPS = {
    0x31: "texture_sample",
    0x71: "texture_load",
    0xF1: "image_write",
    0xB1: "block_image_store",
    0x09: "st_tile",
    0x49: "ld_tile",
}

DIM_NAMES = ["1D", "2D", "3D", "Cube"]
LOD_NAMES = ["auto", "zero", "bias", "level"]


def analyze_textures(data):
    """Scan for texture operations."""
    ops = Counter()
    details = []
    offset = 0

    while offset < len(data) - 1:
        word = struct.unpack_from("<H", data, offset)[0]
        opc = word & 0xFF

        if opc in TEX_OPS:
            name = TEX_OPS[opc]
            ops[name] += 1

            dim_str = ""
            lod_str = ""
            if offset + 4 <= len(data):
                dim = (word >> 7) & 0x3
                dim_str = DIM_NAMES[dim] if dim < len(DIM_NAMES) else f"dim{dim}"

                if opc in (0x31, 0x71) and offset + 4 <= len(data):
                    word2 = struct.unpack_from("<H", data, offset + 2)[0]
                    lod = (word2 >> 10) & 0x3
                    lod_str = LOD_NAMES[lod] if lod < len(LOD_NAMES) else f"lod{lod}"

            details.append((offset, name, dim_str, lod_str))

        offset += 2

    return ops, details


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        data = f.read()

    ops, details = analyze_textures(data)

    print(f"Texture Operations: {sys.argv[1]}")
    print(f"Total texture ops: {sum(ops.values())}")
    print()

    for name, count in ops.most_common():
        print(f"  {name:20s} {count:5d}")

    if details:
        print("\nDetails:")
        for offset, name, dim, lod in details[:30]:
            info = dim
            if lod:
                info += f", {lod}"
            print(f"  0x{offset:06x}: {name} [{info}]")
