# Risk Assessment

## Project: ghidra-applegpu

### Purpose
Reverse engineering tool for analyzing Apple GPU (AGX) shader binaries
within the Ghidra software reverse engineering framework.

### Risk Classification: LOW

### Attack Surface
- **Input:** Untrusted binary files (Metal Binary Archives, Mach-O, raw GPU code)
- **Processing:** File parsing (loader), instruction decoding (Sleigh), analysis (Java)
- **Output:** Disassembly listing, decompiled code (read-only analysis)

### Risks
1. **Malformed input** — Crafted binary could trigger parser bugs. Mitigated by
   bounds checking in loader and Ghidra's built-in Mach-O safeguards.
2. **Resource exhaustion** — Very large binaries could consume memory. Mitigated
   by size limits in raw binary detection.
3. **Incorrect disassembly** — ISA is reverse-engineered; errors possible.
   Mitigated by validation against applegpu.py ground truth.

### No External Dependencies
The module uses only Ghidra's built-in APIs. No third-party libraries.
