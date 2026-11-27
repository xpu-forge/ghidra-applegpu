# Risk Assessment

> **Superseded in part.** This document predates the operand-level audit in
> [`VALIDATION.md`](VALIDATION.md). Three of its conclusions no longer hold:
> the "AGX2" grammar is not a G15/G16 model (it is bit-compatible with a
> G13-only decoder on all 555 of Mesa's own test encodings); the `g16_unkXX`
> constructors it treats as encoding coverage were placeholders with invented
> names and guessed lengths, and have been withdrawn; and the G14/G15
> extension constructors it records as "real" were self-declared UNVALIDATED
> opcode assignments, also withdrawn. Read `VALIDATION.md` first. Files it
> names that no longer exist -- `applegpu_g14_ext.sinc`,
> `applegpu_g15_ext.sinc`, `applegpu_g16.sinc` and `docs/opcodes.csv` -- have
> been deleted; its file references are historical.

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

### R8 — G14 / G15 generation-specific opcodes use UNVALIDATED encodings
The work that closed gaps **G1 and G2** in `docs/GAP_AUDIT.md`
added real per-generation constructors to `applegpu_g14_ext.sinc` and
`applegpu_g15_ext.sinc`. The pcodeop names (`agx_ray_query_*`,
`agx_mesh_*`, `agx_simd_matrix_*`, `agx_bf16_*`, plus the G14 subgroup
reductions / gather4 / barriers) are stable and mapped to Metal shading
language intrinsics with well-understood semantics.

**However, the SLEIGH `opcN` / `op16` patterns chosen to dispatch into
these constructors are best-effort guesses** -- they pick numeric slots
that are currently *unused* in the G13 base ISA but they have **not been
cross-checked against silicon traces**. Public reference disassemblers
(`dougallj/applegpu`) only cover G13/M1; for M3/M4 there is no
authoritative ground-truth disassembler we could diff against.

Consequence: importing a real M3 / M4 binary into Ghidra with the G15
spec selected will:

- Decode any byte stream that happens to start with one of these chosen
  opcodes as the corresponding mesh / RT / matrix instruction
  (i.e. it *might* be wrong in that case).
- Decode all genuine M3/M4 binaries that use ray / mesh / matrix
  intrinsics into one of the catch-all `g16_unkXX` slots in
  `applegpu_g16.sinc` (i.e. the *new* constructors might never fire
  on real silicon binaries until we re-map them).

Every constructor body is therefore annotated `# UNVALIDATED:` in the
SLEIGH source. Bit-exact encoding work is the next milestone; a
disassembled-byte regression suite over public M3 / M4 sample shaders
will gate any future "validated" status.

Mitigation:
- All bodies use the well-known `agx_*` pcodeops so downstream analyzers
  show the right *name* to the user even when the encoding match is
  speculative.
- `applegpu_g13.slaspec` does **not** include the G14 / G15 ext files,
  so G13 imports are unaffected.
- `docs/GAP_AUDIT.md` records this caveat alongside the closure of
  gaps G1 / G2.
