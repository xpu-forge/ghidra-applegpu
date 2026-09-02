#!/usr/bin/env python3
"""
Compare Ghidra disassembly output against applegpu.py ground truth.

Usage:
    python3 compare_disasm.py <ghidra_output.txt> <applegpu_output.txt>
    python3 compare_disasm.py --generate <shader.bin>  # generate applegpu.py output
"""

import sys
import re
import subprocess


def parse_disasm_line(line):
    """Parse a disassembly line into (address, mnemonic, operands)."""
    line = line.strip()
    if not line or line.startswith("#") or line.startswith(";"):
        return None

    # Try address: mnemonic operands format
    m = re.match(r"(?:0x)?([0-9a-fA-F]+)[:\s]+(\S+)\s*(.*)", line)
    if m:
        return (int(m.group(1), 16), m.group(2).lower(), m.group(3).strip())

    return None


def normalize_mnemonic(mnem):
    """Normalize mnemonic for comparison (strip suffixes, aliases)."""
    # Strip type suffixes
    mnem = re.sub(r"\.(f32|f16|i32|i16|u32|u16|sat)$", "", mnem)
    # Normalize aliases
    aliases = {
        "isub": "iadd",
        "imsub": "imad",
    }
    return aliases.get(mnem, mnem)


def compare_files(ghidra_path, applegpu_path):
    """Compare two disassembly outputs."""
    with open(ghidra_path) as f:
        ghidra_lines = [
            parse_disasm_line(line) for line in f if parse_disasm_line(line)
        ]

    with open(applegpu_path) as f:
        ref_lines = [parse_disasm_line(line) for line in f if parse_disasm_line(line)]

    matches = 0
    mismatches = 0
    ghidra_only = 0
    ref_only = 0

    # Build address maps
    ghidra_map = {addr: (mnem, ops) for addr, mnem, ops in ghidra_lines}
    ref_map = {addr: (mnem, ops) for addr, mnem, ops in ref_lines}

    all_addrs = sorted(set(ghidra_map.keys()) | set(ref_map.keys()))

    print(f"{'Address':>8s}  {'Ghidra':>20s}  {'applegpu.py':>20s}  {'Status':>10s}")
    print("-" * 65)

    for addr in all_addrs:
        g = ghidra_map.get(addr)
        r = ref_map.get(addr)

        if g and r:
            g_mnem = normalize_mnemonic(g[0])
            r_mnem = normalize_mnemonic(r[0])

            if g_mnem == r_mnem:
                matches += 1
                status = "OK"
            else:
                mismatches += 1
                status = "MISMATCH"
                print(f"0x{addr:06x}  {g[0]:>20s}  {r[0]:>20s}  {status:>10s}")
        elif g and not r:
            ghidra_only += 1
        elif r and not g:
            ref_only += 1
            print(f"0x{addr:06x}  {'---':>20s}  {r[0]:>20s}  {'MISSING':>10s}")

    total = matches + mismatches + ref_only
    accuracy = 100.0 * matches / total if total > 0 else 0

    print(f"\n{'=' * 65}")
    print(f"Matches:    {matches}/{total} ({accuracy:.1f}%)")
    print(f"Mismatches: {mismatches}")
    print(f"Missing:    {ref_only} (in applegpu.py but not Ghidra)")
    print(f"Extra:      {ghidra_only} (in Ghidra but not applegpu.py)")

    return accuracy


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    if sys.argv[1] == "--generate":
        # Generate applegpu.py disassembly
        binary_path = sys.argv[2]
        try:
            result = subprocess.run(
                ["python3", "applegpu.py", "disassemble", binary_path],
                capture_output=True,
                text=True,
                timeout=30,
            )
            print(result.stdout)
            if result.stderr:
                print(result.stderr, file=sys.stderr)
        except FileNotFoundError:
            print("Error: applegpu.py not found. Clone from:")
            print("  git clone https://github.com/dougallj/applegpu.git")
            sys.exit(1)
    else:
        compare_files(sys.argv[1], sys.argv[2])
