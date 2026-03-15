#!/usr/bin/env python3
"""
Opcode-table coverage tool for Apple GPU binaries.

Scans a GPU binary and reports how many of its bytes fall under an opcode this
table knows about.

Read the number it prints narrowly. It does NOT exercise the SLEIGH grammar --
this is a second, independent opcode table that happens to live in the same
repository -- and "covered" here means only "the lead byte is in the table
below", not "decoded correctly". A byte pattern can be covered at 100% while
every operand around it is wrong. The measurement that answers the question
people actually want answered is in docs/VALIDATION.md, which compares the
compiled grammar's rendered operands against a community reference decoder.

Usage:
    python3 decode_coverage.py <shader.bin>
    python3 decode_coverage.py --dir test/kernels/
"""
import sys
import os
import struct
from collections import Counter

# Known opcodes with their expected instruction lengths
KNOWN_OPCODES = {
    0x00: ("nop",               2),
    0x02: ("fcmpsel",           8),
    0x05: ("device_load",       8),
    0x08: ("trap",              2),
    0x09: ("st_tile",           8),
    0x0A: ("funop",             4),
    0x0E: ("iadd",              8),
    0x12: ("icmpsel",           8),
    0x14: ("ret",               2),
    0x15: ("atomic",            8),
    0x16: ("hmul",              4),
    0x1A: ("fmul",              4),
    0x1E: ("imad",              8),
    0x21: ("iter",              8),
    0x26: ("hadd",              4),
    0x29: ("local_store",       6),
    0x2A: ("fadd",              4),
    0x2E: ("bfi",               8),
    0x31: ("texture_sample",    8),
    0x35: ("stack_load",        8),
    0x36: ("hfma",              6),
    0x38: ("wait",              2),
    0x3A: ("ffma",              6),
    0x3E: ("convert/iunop",     6),
    0x41: ("zs_emit",           4),
    0x42: ("if_fcmp",           6),
    0x45: ("device_store",      8),
    0x48: ("doorbell",          2),
    0x49: ("ld_tile",           8),
    0x52: ("if_icmp/flow",      6),
    0x58: ("wait_pix",          2),
    0x62: ("mov_imm",           4),
    0x65: ("local_atomic",      6),
    0x69: ("local_load",        6),
    0x71: ("texture_load",      8),
    0x72: ("get_sr",            4),
    0x7E: ("bitop",             6),
    0x88: ("stop",              2),
    0x98: ("signal_pix",        2),
    0xB1: ("block_img_store",   10),
    0xB5: ("stack_store",       6),
    0xC5: ("uniform_store",     8),
    0xF1: ("image_write",       6),
    0xF5: ("memory_barrier",    2),
}

# 16-bit opcodes (checked as full 16-bit word)
KNOWN_OP16 = {
    0x0068: ("threadgroup_barrier", 2),
    0x7FC1: ("sample_mask",         6),
    0xC000: ("jmp_exec_any",        6),
    0xC010: ("call",                6),
    0xC020: ("jmp_exec_none",       6),
}


def get_instr_length(data, offset):
    """Determine instruction length from opcode and L-bit."""
    if offset + 2 > len(data):
        return None, None, None

    word = struct.unpack_from('<H', data, offset)[0]
    opc8 = word & 0xFF
    lbit = (word >> 15) & 1

    # Check 16-bit opcodes first
    if word in KNOWN_OP16:
        name, base_len = KNOWN_OP16[word]
        return name, base_len, True

    if opc8 in KNOWN_OPCODES:
        name, short_len = KNOWN_OPCODES[opc8]
        # L-bit extends length by 2 bytes for most instructions
        length = short_len + (2 if lbit else 0)
        # Fixed-length instructions (2-byte) don't extend
        if short_len == 2:
            length = 2
        # 8-byte instructions stay 8 regardless of L-bit
        if short_len == 8:
            length = 8 + (2 if lbit else 0)
        return name, min(length, 12), True

    return f"unknown_0x{opc8:02x}", 2, False


def analyze_file(filepath):
    """Analyze a single binary file for decode coverage."""
    with open(filepath, 'rb') as f:
        data = f.read()

    decoded = Counter()
    unknown = Counter()
    total = 0
    offset = 0

    while offset < len(data) - 1:
        name, length, known = get_instr_length(data, offset)
        if name is None:
            break

        total += 1
        if known:
            decoded[name] += 1
        else:
            unknown[name] += 1

        offset += length

    return decoded, unknown, total


def print_report(filepath, decoded, unknown, total):
    """Print decode coverage report."""
    known_count = sum(decoded.values())
    unknown_count = sum(unknown.values())
    coverage = 100.0 * known_count / total if total > 0 else 0

    print(f"\n{'=' * 60}")
    print(f"Decode Coverage: {filepath}")
    print(f"{'=' * 60}")
    print(f"Total instructions: {total}")
    print(f"Decoded:           {known_count} ({coverage:.1f}%)")
    print(f"Unknown:           {unknown_count} ({100 - coverage:.1f}%)")
    print()

    if decoded:
        print("Decoded opcodes:")
        for name, count in decoded.most_common():
            print(f"  {name:25s} {count:5d}")

    if unknown:
        print("\nUnknown opcodes (need implementation):")
        for name, count in unknown.most_common():
            print(f"  {name:25s} {count:5d}")

    return coverage


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: decode_coverage.py <shader.bin> [shader2.bin ...]")
        print("       decode_coverage.py --dir <directory>")
        sys.exit(1)

    files = []
    if sys.argv[1] == "--dir":
        directory = sys.argv[2] if len(sys.argv) > 2 else "."
        for f in sorted(os.listdir(directory)):
            if f.endswith(('.bin', '.gpu')):
                files.append(os.path.join(directory, f))
    else:
        files = sys.argv[1:]

    total_coverage = []
    for filepath in files:
        decoded, unknown, total = analyze_file(filepath)
        cov = print_report(filepath, decoded, unknown, total)
        total_coverage.append(cov)

    if len(total_coverage) > 1:
        avg = sum(total_coverage) / len(total_coverage)
        print(f"\n{'=' * 60}")
        print(f"Average decode coverage: {avg:.1f}% across {len(files)} files")
