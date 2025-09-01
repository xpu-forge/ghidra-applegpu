#!/usr/bin/env python3
"""
Analyze an Apple GPU shader binary and print instruction statistics.
Compares against applegpu.py disassembly if available.

Usage:
    python3 analyze_shader.py <shader.bin>
"""
import sys
import struct
from collections import Counter

# Opcode names (low byte)
OPCODES = {
    0x00: "nop",
    0x02: "fcmpsel",
    0x05: "device_load",
    0x08: "trap",
    0x09: "image_write",
    0x0A: "funop",
    0x0E: "iadd",
    0x12: "icmpsel",
    0x14: "ret",
    0x15: "atomic",
    0x16: "hmul",
    0x1A: "fmul",
    0x1E: "imad",
    0x26: "hadd",
    0x29: "local_store",
    0x2A: "fadd",
    0x2E: "bfi",
    0x31: "texture_sample",
    0x35: "stack_load",
    0x36: "hfma",
    0x38: "wait",
    0x3A: "ffma",
    0x3E: "convert",
    0x42: "if_fcmp",
    0x45: "device_store",
    0x49: "tile_op",
    0x52: "flow_ctrl",
    0x62: "mov_imm",
    0x65: "local_atomic",
    0x69: "local_load",
    0x71: "texture_load",
    0x72: "get_sr",
    0x7E: "bitop",
    0x88: "stop",
    0xB5: "stack_store",
    0xC5: "uniform_store",
    0xD2: "mov",
    0xF5: "memory_barrier",
}


def analyze(data: bytes):
    """Print opcode frequency analysis."""
    counts = Counter()
    offset = 0
    total = 0

    while offset < len(data) - 1:
        opc = data[offset]
        name = OPCODES.get(opc, f"unknown_0x{opc:02x}")
        counts[name] += 1
        total += 1
        # Simple heuristic for instruction length (2 bytes minimum)
        offset += 2

    print(f"Total instruction words: {total}")
    print(f"Unique opcodes: {len(counts)}")
    print()
    print("Opcode frequency:")
    for name, count in counts.most_common():
        pct = 100.0 * count / total
        print(f"  {name:20s} {count:5d}  ({pct:.1f}%)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        data = f.read()

    analyze(data)
