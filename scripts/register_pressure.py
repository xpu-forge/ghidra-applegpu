#!/usr/bin/env python3
"""
Estimate register pressure in Apple GPU binaries.

Scans instructions for register indices to determine the maximum
GPR and uniform register usage.

Usage:
    python3 register_pressure.py <shader.bin>
"""

import sys
import struct


def analyze_registers(data):
    """Estimate register usage from instruction encoding."""
    gpr_used = set()
    uniform_used = set()
    sr_used = set()

    offset = 0
    while offset < len(data) - 1:
        word = struct.unpack_from("<H", data, offset)[0]
        opc = word & 0xFF

        # get_sr: SR index at bits 16-22 of 32-bit instruction
        if opc == 0x72 and offset + 4 <= len(data):
            word2 = struct.unpack_from("<H", data, offset + 2)[0]
            sr_idx = word2 & 0x7F
            sr_used.add(sr_idx)

        # Destination register: bits 10-14 (5-bit index, 0-31 range)
        dst = (word >> 10) & 0x1F
        gpr_used.add(dst)

        # For 4+ byte instructions, look at source register fields
        if offset + 4 <= len(data):
            word2 = struct.unpack_from("<H", data, offset + 2)[0]
            src_val = word2 & 0x3F  # bits 16-21
            src_typ = (word2 >> 6) & 0xF  # bits 22-25

            if (src_typ >> 2) == 0b10:  # GPR
                gpr_used.add(src_val & 0x1F)
            elif (src_typ >> 2) == 0b01:  # Uniform
                uniform_used.add(src_val)

        offset += 2

    return gpr_used, uniform_used, sr_used


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        data = f.read()

    gpr, uniform, sr = analyze_registers(data)

    print(f"Register Pressure Analysis: {sys.argv[1]}")
    print(
        f"GPR registers used:     {len(gpr):3d} / 128  (max index: r{max(gpr) if gpr else 0})"
    )
    print(
        f"Uniform registers used: {len(uniform):3d} / 256  (max index: u{max(uniform) if uniform else 0})"
    )
    print(f"Special registers read: {len(sr):3d} / 128")

    if sr:
        print(f"\nSpecial registers accessed: {sorted(sr)}")
