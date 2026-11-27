# AGX2 (G15/G16) rebuild status

> **Superseded in part.** This document predates the operand-level audit in
> [`VALIDATION.md`](VALIDATION.md). Three of its conclusions no longer hold:
> the "AGX2" grammar is not a G15/G16 model (it is bit-compatible with a
> G13-only decoder on all 555 of Mesa's own test encodings); the `g16_unkXX`
> constructors it treats as encoding coverage were placeholders with invented
> names and guessed lengths, and have been withdrawn; and the G14/G15
> extension constructors it records as "real" were self-declared UNVALIDATED
> opcode assignments, also withdrawn. Read `VALIDATION.md` first.
>
> **Every file it cites as evidence has since been deleted** --
> `applegpu_g14_ext.sinc`, `applegpu_g15_ext.sinc`, `applegpu_g16.sinc` and
> `docs/opcodes.csv`. Its file references are historical, not paths you can
> follow. It is kept because the withdrawal of those constructors is part of
> the record and deleting the audit would erase the evidence that it happened,
> not because any inventory in it is current.

## Summary

The G15 and G16 Ghidra variants now carry a **real, machine-generated AGX2
instruction grammar** derived bit-exactly from Mesa's machine-readable Apple GPU
ISA (`src/asahi/isa/AGX2.xml`, 136 instructions, the G15/G16-era "AGX2"
encoding). They are no longer placebos byte-identical to G13.

- Generator: `scripts/gen_agx2_sleigh.py` — imports Mesa's `isa.py`, mirrors its
  `match_instr()` truncate-to-length-then-mask decode logic, and emits SLEIGH
  constructors into `data/languages/applegpu_agx2.sinc`.
- Wiring: `applegpu_g15.slaspec` and `applegpu_g16.slaspec` `@include` the
  generated grammar (and define their own variable-length token layout). The
  `applegpu.ldefs` now exposes a distinct `AppleGPU:LE:32:G16` variant.
- Oracle: Mesa's `src/asahi/isa/test/cases.txt` (555 cases, MIT), read from a
  Mesa checkout named by `MESA_DIR`.
- Test: `tests/test_agx2_corpus.py` disassembles every corpus case with the
  compiled G15/G16 language and asserts the base mnemonic.

## Why a separate grammar (not an extension of G13)

The legacy G13 spec (`applegpu_base.sinc` + `applegpu_alu.sinc` ...) is a
hand-derived encoding from the dougallj/applegpu era. Its opcode field layout
and mnemonics (`iadd`, `mov_imm16`, `icmpsel`, ...) do **not** match the AGX2.xml
ground truth (`iadd`, `ldimm`, `csel`, `hfma`, `smpf`, `load`, ...). Mixing the
two encodings in one slaspec is unsound, so G15/G16 get a clean AGX2 grammar and
G13/G14 are left untouched (no regression).

## Variable-length traps hit

AGX2 is genuinely variable length (2..12 bytes, 2-byte aligned). Notes:

1. **A SLEIGH constructor consumes exactly the tokens it references.** A single
   64-bit token would force every instruction to eat 8 bytes. The grammar
   instead defines one 16-bit token per even byte (`w0..w5`) and each
   constructor chains only as many words as its instruction is long — mirroring
   the G13 instr16 + chained-extension idiom, byte-faithful to AGX2.

2. **Deep discriminator bits.** Many mnemonics share a low opcode byte and
   differ only in high bits (e.g. `iadd` vs `isub` at bit 27; `imul` at bits
   36..55; the bitwise truth-table ops at bits 38..39). The generator pins every
   discriminator bit Mesa's `exact.mask` covers, across whichever word holds it.

3. **Truncate-then-mask + the length bit.** Mesa selects the instruction length
   from a length bit (default bit 15), truncates the raw word to that many
   bytes, *then* applies the opcode mask. So a short form's high mask bits are
   truncated away. The generator replays this exactly and pins the length bit so
   short and long forms stay disjoint and the right byte count is consumed.

4. **Short-form opcode collapse.** The 4-byte funop short forms
   (`floor`/`ceil`/`trunc`/`rint`/`rcp`/`rsqrt`/...) have their function-selector
   bits (32..41) truncated at 4 bytes, leaving byte-identical patterns. Mesa's
   first-match returns whichever is listed first; SLEIGH rejects duplicate
   patterns outright. The generator collapses such identical patterns to the
   Mesa-earliest instruction. The oracle corpus does not exercise the ambiguous
   short forms, so this does not cost corpus accuracy.

5. **Shared cspec/pspec spaces & registers.** The G15/G16 grammar must define
   the `device_mem`/`local_mem` address spaces and the `r*`/`u*`/`sr*`/`pc`/`sp`/
   `exec_*` registers that the *shared* `applegpu.cspec` and `applegpu.pspec`
   reference, or Ghidra fails to build the compiler spec. The generated header
   reproduces the G13 bank layout for compatibility.

## Decode-path note (environment)

pyghidra is installed, but in this sandbox its *embedded* JVM cannot allocate an
executable code cache (SIGBUS `BUS_ADRALN` in `CodeHeap::allocate`), so the
in-process pyghidra harness (`tests/agx2_decode_harness.py`) crashes the JVM. A
*separate* `java` process (Ghidra's `support/sleigh` and `support/analyzeHeadless`)
works fine. The corpus test therefore drives decode via `analyzeHeadless` +
`scripts/Agx2CorpusDecode.java` in a child JVM. The pyghidra harness is retained
for environments without the RWX restriction.

## Out of scope (unchanged)

- Operand rendering and p-code semantics for AGX2 (the gate is base-mnemonic
  fidelity; constructors emit a single `agx2_op()` placeholder, as the prior G16
  stubs did).
- `applegpu.opinion` still force-selects G13 for Mach-O AppleGPU imports
  (auto-selection of G15/G16 is a separate gap, G9).
