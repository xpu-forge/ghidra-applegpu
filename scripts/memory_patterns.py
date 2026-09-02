#!/usr/bin/env python3
"""
Analyze memory access patterns in Apple GPU binaries.

Identifies device_load/store, local_load/store, atomic, and texture
operations. Reports access pattern statistics.

Usage:
    python3 memory_patterns.py <shader.bin>
"""

import sys
import struct
from collections import Counter

MEM_OPS = {
    0x05: "device_load",
    0x45: "device_store",
    0x35: "stack_load",
    0xB5: "stack_store",
    0x69: "local_load",
    0x29: "local_store",
    0x15: "atomic",
    0x65: "local_atomic",
    0xC5: "uniform_store",
    0x31: "texture_sample",
    0x71: "texture_load",
    0x09: "st_tile",
    0x49: "ld_tile",
    0xF1: "image_write",
}

FORMAT_NAMES = ["i8", "i16", "i32", "f16"]


def analyze_memory(data):
    """Scan for memory operations and collect statistics."""
    ops = Counter()
    details = []
    offset = 0

    while offset < len(data) - 1:
        word = struct.unpack_from("<H", data, offset)[0]
        opc = word & 0xFF

        if opc in MEM_OPS:
            name = MEM_OPS[opc]
            ops[name] += 1

            # Extract format bits (7-8) if instruction is long enough
            fmt_str = ""
            if offset + 4 <= len(data):
                fmt = (word >> 7) & 0x3
                if fmt < len(FORMAT_NAMES):
                    fmt_str = FORMAT_NAMES[fmt]

            details.append((offset, name, fmt_str))

        offset += 2

    return ops, details


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        data = f.read()

    ops, details = analyze_memory(data)

    print(f"Memory Access Patterns: {sys.argv[1]}")
    print(f"Total memory operations: {sum(ops.values())}")
    print()

    # Categorize
    global_ops = sum(v for k, v in ops.items() if k.startswith("device"))
    local_ops = sum(v for k, v in ops.items() if k.startswith("local"))
    stack_ops = sum(v for k, v in ops.items() if k.startswith("stack"))
    tex_ops = sum(
        v
        for k, v in ops.items()
        if k.startswith("texture") or k in ("image_write", "ld_tile", "st_tile")
    )
    atomic_ops = sum(v for k, v in ops.items() if "atomic" in k)

    print(f"  Global (device):  {global_ops:5d}")
    print(f"  Local (tgroup):   {local_ops:5d}")
    print(f"  Stack (private):  {stack_ops:5d}")
    print(f"  Texture/image:    {tex_ops:5d}")
    print(f"  Atomic:           {atomic_ops:5d}")
    print()

    print("Detailed breakdown:")
    for name, count in ops.most_common():
        print(f"  {name:20s} {count:5d}")

    if details:
        print("\nFirst 20 memory operations:")
        for offset, name, fmt in details[:20]:
            fmt_info = f" [{fmt}]" if fmt else ""
            print(f"  0x{offset:06x}: {name}{fmt_info}")
