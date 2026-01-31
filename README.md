<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# ghidra-applegpu

Ghidra processor module for **Apple GPU (AGX)** — disassembly and decompilation
of native Metal GPU shader binaries.

The first public Ghidra module for Apple GPU code.

## Supported Hardware

| Generation | Codename | Chips | GPU | Status |
|---|---|---|---|---|
| **G13** | Tonga | A14, M1/Pro/Max/Ultra | AGX G13G | Primary (only spec with real constructors) |
| **G14** | Staten | A15, A16, M2/Pro/Max/Ultra | AGX G14G | Stub (placeholder slaspec — see Status) |
| **G15/G16** | — | A17 Pro, M3/M4 + Pro/Max | AGX G15+ | Stub / partial encoding only — see Status |

> **Honest status:** the G14 and G15 `.sla` artifacts are currently
> byte-identical to G13 (same MD5). Selecting G14 or G15 in Ghidra's
> language picker does not yet give you generation-specific semantics.
> See [`docs/GAP_AUDIT.md`](docs/GAP_AUDIT.md) for the full audit.

## Supported Binary Formats

| Format | Magic | Description |
|---|---|---|
| Metal Binary Archive | `0xCBFEBABE` | Fat binary wrapping Mach-O GPU dylibs |
| Mach-O GPU dylib | `0xFEEDFACF` | cputype `0x1000013`, MH_GPU_DYLIB |
| Raw GPU binary | — | Bare instruction bytes |

> Standard `.metallib` files (magic `MTLB`) contain LLVM bitcode (AIR),
> not native code. Use `generate_binary_archive.swift` to produce native code.

## Features

### Instruction Decoding (~100 opcodes)
- **Integer ALU:** `iadd`, `isub`, `imad`, `imsub`, `bfi`, `extr`, `asr`, `bitop`, `convert`, `icmpsel`
- **Float ALU:** `fadd`, `fmul`, `ffma` (32-bit and 16-bit variants)
- **Float unary:** `floor`, `ceil`, `trunc`, `roundeven`, `rcp`, `rsqrt`, `sin_pt_1`, `sin_pt_2`, `log2`, `exp2`, `dfdx`, `dfdy`
- **Move:** `mov_imm16`, `mov_imm32`, `get_sr`
- **Bitwise:** `bitop` (truth-table AND/OR/XOR/etc.), `bitrev`, `popcount`, `ffs`, `intl`
- **Control flow:** `if_icmp`, `if_fcmp`, `else_icmp`, `else_fcmp`, `while_icmp`, `while_fcmp`, `pop_exec`, `jmp_exec_any`, `jmp_exec_none`, `call`, `ret`, `stop`, `trap`
- **Memory:** `device_load`, `device_store`, `local_load`, `local_store`, `stack_load`, `stack_store`, `atomic`, `local_atomic`, `uniform_store`
- **Texture:** `texture_sample`, `texture_load`, `image_write`, `block_image_store`, `ld_tile`, `st_tile`, `iter`, `sample_mask`, `zs_emit`
- **Sync:** `wait`, `threadgroup_barrier`, `memory_barrier`, `wait_pix`, `signal_pix`, `doorbell`

### Loader
- Metal Binary Archive fat binary parsing (multi-architecture)
- Mach-O GPU dylib load commands and section parsing
- Code sections: `__TEXT,__compute`, `__TEXT,__vertex`, `__TEXT,__fragment`, `__TEXT,__text`, `__TEXT,__visible`, `__TEXT,__kernel`
- Symbol table parsing for shader entry points
- Raw binary fallback with heuristic detection

### Analyzer
- Special register annotation (threadIdx, blockIdx, gridDim equivalents)
- Memory operation annotation (global/local/stack/atomic)
- Execution mask flow annotation (push/flip/pop/reconverge)
- Kernel prologue detection
- Force-disassembly for divergent GPU control flow
- Wait/barrier/stop comments

### Multi-Generation
- G13, G14, G15, G16 language variants are declared in `applegpu.ldefs`.
- **G15/G16 (AGX2) are real**, generated from Mesa's `AGX2.xml` by
  `scripts/gen_agx2_sleigh.py` (not G13-identical placebos — the compiled
  `g15.sla`/`g16.sla` differ from `g13.sla` and from each other).
  **Verified: G16 decodes the 555-case Mesa oracle corpus at 100%
  base-mnemonic match** (`tests/test_agx2_corpus.py`).
- **G14** carries scaffold extensions (subgroup/gather4/barrier) whose
  encodings remain UNVALIDATED (ldefs flags this; see
  `docs/RISK_ASSESSMENT.md` R8).
- **Auto-selection by GPU family:** `AppleGpuLoader` reads the Mach-O
  `cpusubtype` and offers the matching language (G13/G14/G16), newest
  preferred, and loads the matching fat slice — so an M3/M4 binary lands
  on the AGX2 (G16) spec automatically. The `applegpu.opinion` entry is
  only a fallback for the built-in Mach-O loader (which keys 64-bit
  Mach-O on cputype alone and so cannot pick by `cpusubtype`). Family map
  is empirical from macOS `file` (M1–M4); see
  `AppleGpuLoader.variantForCpusubtype`. (Gap G9 addressed.)

## Status & Known Limitations

This module is a work in progress. Treat the items below as load-bearing
caveats when interpreting Ghidra output, and read
[`docs/GAP_AUDIT.md`](docs/GAP_AUDIT.md) for the full read-only audit
(gap IDs G1–G15, risk flags R1–R7, recommended priority sketch).

- **G15/G16 (AGX2) are real, not placebos** (gap G1 closed in 659a1de):
  generated from Mesa `AGX2.xml`; `g15.sla`/`g16.sla` are distinct from
  `g13.sla`. G16 is verified at **100% base-mnemonic decode** on the
  555-case Mesa oracle corpus. G14 extensions remain UNVALIDATED.
- **Decode vs. semantics.** Decode coverage measures **encoding match**;
  P-code/semantic fidelity for the newest opcodes is tracked separately
  (gap G2 / risk R2, see `docs/GAP_AUDIT.md`).
- **GPU-family auto-selection** is handled by `AppleGpuLoader` from the
  Mach-O `cpusubtype` (not the opinion — Ghidra keys 64-bit Mach-O on
  cputype alone). M1→G13, M2→G14, M3/M4→G16 (AGX2). Unknown subtypes
  fall back to G13. (Gap G9 addressed; risk R3 reduced.)
- **Fat-binary loader silently drops slices > 0.** `AppleGpuLoader.java`
  loads only the first slice of a Metal Binary Archive (`if (i == 0)`).
  Additional slices (e.g. M3/M4 in an Apple-shipped fat archive) are
  discarded without a warning. (Gap G10, risk R4.)
- **No ray-tracing, mesh / task shading, or M4 tensor / matrix-
  cooperative instructions are modelled.** (Gaps G3, G4, G5.)
- **`docs/opcodes.csv` is stale.** It covers ~45 opcodes; the 30+ new
  G16 opcodes added to `applegpu_g16.sinc` are not yet in the CSV.
  (Gap G8.)
- **Headless decode regression now exists:** `tests/test_agx2_corpus.py`
  drives `analyzeHeadless` + `scripts/Agx2CorpusDecode.java` over the
  555-case Mesa oracle (G16 + G15) and gates on base-mnemonic match.
  Semantic (P-code) regression on `test/kernels/` is still TODO.
  (Gap G11, risk R5 — partially addressed.)

## Building

Requires [Ghidra](https://ghidra-sre.org/) 11.0+ and JDK 17+.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
gradle buildExtension
```

The extension ZIP will be in `dist/`.

## Installation

1. Open Ghidra → **File → Install Extensions**
2. Click **+** and select the ZIP from `dist/`
3. Restart Ghidra

Or for development:
```bash
ln -s $(pwd) $GHIDRA_INSTALL_DIR/Ghidra/Processors/AppleGPU
```

## Usage

1. Import a Metal Binary Archive or GPU binary
2. Select **AppleGPU G13** (or G14/G15) as the language
3. Analyze — the Apple GPU Analyzer automatically:
   - Annotates `get_sr` with register names
   - Labels memory access patterns
   - Marks exec mask operations
   - Force-disassembles divergent paths

### Ghidra Scripts

Run from Ghidra's Script Manager (`Window → Script Manager`):
- **AppleGpuShaderInfo.java** — Shader statistics (opcode distribution, register usage)
- **AppleGpuAnnotateSR.java** — Annotate all get_sr with CUDA equivalents
- **AppleGpuForceDisassemble.java** — Force-disassemble at 2-byte boundaries

## Generating Test Binaries

```bash
# Compile Metal shaders (macOS + Xcode required)
./scripts/compile_test_shaders.sh

# Generate native binary archive
swift scripts/generate_binary_archive.swift kernel.metallib kernel.metalarchive

# Extract native code from archive
python3 scripts/extract_metal_archive.py kernel.metalarchive test/kernels/
```

## Analysis Scripts

| Script | Description |
|---|---|
| `decode_coverage.py` | Track ISA decode coverage percentage |
| `compare_disasm.py` | Validate against applegpu.py ground truth |
| `extract_metal_archive.py` | Extract native code from binary archives |
| `divergence_analysis.py` | Exec mask stack depth analysis |
| `memory_patterns.py` | Memory access pattern statistics |
| `texture_analysis.py` | Texture operation analysis |
| `register_pressure.py` | GPR/uniform register usage estimate |
| `analyze_shader.py` | General opcode frequency analysis |

## References

- [dougallj/applegpu](https://github.com/dougallj/applegpu) — Python disassembler/emulator (BSD-3-Clause)
- [Mesa Asahi compiler](https://gitlab.freedesktop.org/mesa/mesa/-/tree/main/src/asahi/compiler) — Production AGX compiler (MIT)
- [Apple GPU ISA docs](https://dougallj.github.io/applegpu/docs.html) — Online instruction reference
- [Alyssa Rosenzweig's blog](https://rosenzweig.io/) — Architecture deep-dives

## Licence

AGPL-3.0-or-later. Copyright (c) 2026 Christopher Wright.

Free for academic, personal, and open-source use: use it, modify it, and
redistribute it, provided you release your changes under the same licence.
This includes running it as a network service — the AGPL's section 13 applies.

If you cannot or do not wish to comply with the AGPL — for example, to use
this module inside a proprietary product — a separate commercial licence is
available. Contact the copyright holder at cwright7101@gmail.com or via
https://github.com/cwright7101.

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). Note that
contributors are asked to grant an additional licensing right so that the
commercial option above can continue to be offered.
