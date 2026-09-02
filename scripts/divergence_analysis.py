#!/usr/bin/env python3
"""
Analyze divergent control flow patterns in Apple GPU binaries.

Finds if/else/while/pop_exec sequences and reports the exec mask stack
depth at each point. Useful for understanding shader control flow structure.

Usage:
    python3 divergence_analysis.py <shader.bin>
"""

import sys
import struct


def analyze_divergence(data):
    """Analyze execution mask stack operations."""
    offset = 0
    depth = 0
    max_depth = 0
    operations = []

    while offset < len(data) - 1:
        word = struct.unpack_from("<H", data, offset)[0]
        opc = word & 0xFF

        if opc == 0x52:  # if_icmp / else_icmp / while_icmp / pop_exec
            if offset + 6 <= len(data):
                cf_type = (word >> 9) & 0x3
                if cf_type == 0b00:  # if
                    depth += 1
                    max_depth = max(max_depth, depth)
                    operations.append((offset, "if_icmp", depth))
                elif cf_type == 0b01:  # else
                    operations.append((offset, "else_icmp", depth))
                elif cf_type == 0b10:  # while
                    depth += 1
                    max_depth = max(max_depth, depth)
                    operations.append((offset, "while_icmp", depth))
                elif cf_type == 0b11:  # pop_exec
                    n = (word >> 11) & 0x3
                    depth = max(0, depth - max(n, 1))
                    operations.append((offset, f"pop_exec({n})", depth))
                offset += 6
                continue

        elif opc == 0x42:  # if_fcmp / else_fcmp / while_fcmp
            if offset + 6 <= len(data):
                cf_type = (word >> 9) & 0x3
                if cf_type == 0b00:
                    depth += 1
                    max_depth = max(max_depth, depth)
                    operations.append((offset, "if_fcmp", depth))
                elif cf_type == 0b01:
                    operations.append((offset, "else_fcmp", depth))
                elif cf_type == 0b10:
                    depth += 1
                    max_depth = max(max_depth, depth)
                    operations.append((offset, "while_fcmp", depth))
                offset += 6
                continue

        elif opc == 0x88:  # stop
            operations.append((offset, "stop", depth))
            offset += 2
            continue

        # Skip other instructions (rough: 2 bytes minimum)
        offset += 2

    return operations, max_depth


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        sys.exit(1)

    with open(sys.argv[1], "rb") as f:
        data = f.read()

    ops, max_depth = analyze_divergence(data)

    print(f"Exec Mask Stack Analysis: {sys.argv[1]}")
    print(f"Max nesting depth: {max_depth}")
    print(f"Total flow operations: {len(ops)}")
    print()
    print(f"{'Offset':>8s}  {'Depth':>5s}  {'Operation'}")
    print("-" * 40)

    for offset, name, depth in ops:
        indent = "  " * depth
        print(f"0x{offset:06x}  {depth:>5d}  {indent}{name}")
