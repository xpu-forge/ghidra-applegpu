<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# ghidra-applegpu

Ghidra processor module for **Apple GPU (AGX)** — disassembly and decompilation
of native Metal GPU shader binaries.

The first public Ghidra module for Apple GPU code.

## Supported Hardware

| Generation | Codename | Chips | Status |
|---|---|---|---|
| **G13** | Tonga | A14, M1 / Pro / Max / Ultra | Modelled. Measured at **18.8% exact operand-level agreement** with the community reference — see below |
| **G14** | Staten | A15, A16, M2 / Pro / Max / Ultra | Shares the G13 grammar. No G14-specific encodings are modelled |
| **G15 / G16** | — | A17 Pro, M3 / M4 + Pro / Max | A mnemonic-only grammar transcribed from Mesa's AGX model. **Not validated for G15/G16 silicon — see below** |

## Accuracy and validation status

Apple publishes no GPU disassembler and no ISA documentation, so **nothing in
this module has been checked against the vendor**, and no claim here should be
read as vendor-confirmed.

What has been measured, against the two independent community models of this
ISA (dougallj/applegpu and Mesa's Asahi AGX model, which agree on the
instruction length of all 555 encodings in Mesa's test corpus and map
one-to-one on mnemonics):

- **G13: 18.8% of encodings decode with fully correct operands** (103 of 549
  scorable cases), and **91% decode to the correct instruction length**. Those
  are the real numbers, measured at operand level for the first time; the
  figure before this audit was 2.2%. It is not a good score. It is a measured
  one, and the gaps behind it are enumerated in
  [`docs/VALIDATION.md`](docs/VALIDATION.md) rather than papered over.
- **G15/G16: unvalidated, and not validatable today.** The grammar for these
  variants is generated from Mesa's `AGX2.xml`, and it reproduces that model
  exactly (555/555 mnemonics and lengths). But "AGX2" is Mesa's second-
  generation *model of the ISA*, not GPU generation two: a decoder written
  purely for the G13 (M1) generation decodes Mesa's entire AGX2 corpus with
  100% length agreement. And real M4-class shader code — the thirteen genuine
  Apple binaries in `test/kernels/` — is decoded by **neither** community
  reference at any alignment. **The G15/G16-era encoding is not publicly
  modelled. This module does not decode it, and does not claim to.**
- **On real M4-class shader bodies, roughly 61% of the instruction stream does
  not decode at all** and comes back UNKNOWN. That number used to read 3.2%,
  because 45 placeholder constructors with invented names, guessed lengths and
  empty semantics had been added to absorb exactly those bytes. They have been
  withdrawn.

- **Derivation harness, separate from the figures above.** The harness in
  [`tools/derive/`](tools/derive/README.md) derives encodings by minimal-pair
  differential compilation — compile two shaders differing in one semantic
  element, diff the native instruction stream. It is measured two ways:

  | | |
  |---|---|
  | the 13 genuine Apple M4 binaries in `test/kernels/`, which the derivation never sees | **13/13 framed end to end, 4110/4110 bytes (100%)** |
  | of those, also dataflow-consistent | **11/13** |
  | source fields naming a register something wrote | **453/495 (91.5%)** |
  | the 534 self-compiled shaders | 534/534 framed, 534/534 consistent |

  **What "100%" means here, and what it does not.** Every instruction in every
  real binary is framed: the stream divides exactly, with nothing left over.
  That is *not* the same as decoding them correctly, and the 11/13 beside it is
  the honest counterweight — only eleven of the thirteen additionally satisfy
  the dataflow check that every value produced is consumed, and the other two
  contain compiler dead code, which is a fact about those binaries rather than
  a gap in the decoder.

  The framing is corroborated by evidence the decoder cannot manufacture:
  **17 of 17 branch displacements, written by Apple's compiler, land exactly on
  instruction boundaries the decoder computed independently.** At a boundary
  density of 0.125 per byte, that is a 4.5e-16 coincidence. A decoder that
  merely tiled bytes plausibly would not survive that test.

  **None of this applies to the SLEIGH module above.** The derived tables have
  not been folded into the grammar, so the G13 figure is unmoved.

A low UNKNOWN count is not evidence of correct decoding, and this module is a
worked example of why. See [`docs/VALIDATION.md`](docs/VALIDATION.md) for the
method, the per-family breakdown, the full list of what is deliberately left
undecoded, and instructions for reproducing every figure above.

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
- G13, G14, G15 and G16 language variants are declared in `applegpu.ldefs`.
  All four build clean under `sleigh -l` (zero "cannot be distinguished").
- **G13** is the hand-written grammar and the only one with operands and
  p-code. **G14** shares it; no G14-specific encoding is modelled.
- **G15/G16** carry a separate grammar generated from Mesa's `AGX2.xml` by
  `scripts/gen_agx2_sleigh.py`. It is mnemonic-only — every constructor is
  `:mnemonic is <bits> { agx2_op(); }`, with no operands and no semantics — and
  the model it transcribes is a G13/G14-era one despite the file's name. See
  [`docs/VALIDATION.md`](docs/VALIDATION.md) §1–2.
- **Auto-selection by GPU family:** `AppleGpuLoader` reads the Mach-O
  `cpusubtype` and offers the matching language (G13/G14/G16), newest
  preferred, and loads the matching fat slice. The `applegpu.opinion` entry is
  only a fallback for the built-in Mach-O loader (which keys 64-bit Mach-O on
  cputype alone and so cannot pick by `cpusubtype`). The family map is
  empirical from macOS `file` (M1–M4); see
  `AppleGpuLoader.variantForCpusubtype`.

## Status & Known Limitations

This module is a work in progress. Treat the items below as load-bearing
caveats when interpreting Ghidra output, and read
[`docs/VALIDATION.md`](docs/VALIDATION.md) for the measurements behind them.

- **Operand fidelity is the limiting factor, not decode coverage.** 18.8% of
  the oracle corpus renders with fully correct operands under G13. The
  remaining families and their specific gaps — memory operand structure,
  compare-select condition codes, the `funop` and `simd_op` selectors, the
  `lsl` shift operand, register numbers above the 6-bit operand field — are
  listed individually in `docs/VALIDATION.md` §4.
- **G15/G16 are not validated for the silicon they are named after**, and real
  M4-class code is decoded by no publicly available model. See §2 of the same
  document.
- **P-code is approximate.** A 16-bit half-register destination writes four
  bytes of p-code where the hardware writes two, because SLEIGH permits one
  export size per table. Most memory and texture operations are opaque
  `agx_*` p-code ops rather than modelled semantics.
- **Fat-binary loader silently drops slices > 0.** `AppleGpuLoader.java`
  loads only the first slice of a Metal Binary Archive (`if (i == 0)`).
  Additional slices are discarded without a warning.
- **No ray-tracing, mesh / task shading, or matrix-cooperative instructions
  are modelled.** Earlier releases carried constructors that claimed to; they
  were opcode assignments chosen by hand, and have been withdrawn.
- **`docs/opcodes.csv` is stale.**
- **The derived tables name under half of what they frame.** `tools/derive/`
  frames every byte of the thirteen real binaries while 30% of the
  instructions it decodes still render as a placeholder rather than a
  named operation. Useful for dataflow reasoning
  over a shader; not yet a readable disassembly, and not yet folded into the
  SLEIGH grammar.
- **Regression coverage.** `tests/test_agx2_corpus.py` drives
  `analyzeHeadless` over the 555-case Mesa corpus and gates the AGX2 grammar
  on base-mnemonic match. The operand-level harness under
  `scripts/validation/` is run by hand; wiring it into CI needs a Ghidra
  runner and a checkout of the reference decoder.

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

## Derivation harness

`tools/derive/` is a separate line of work from the SLEIGH grammar: it derives
AGX encodings by minimal-pair differential compilation and records what each
claim rests on. See
[`tools/derive/README.md`](tools/derive/README.md) for the method, the
established fields, the rules that were rejected *after* they improved the
headline figure, and the open gaps.

| Tool | Description |
|---|---|
| `coverage.py` | Corpus decode measurement — tiling, dataflow consistency, operand validity |
| `harvest.py` | Lengths from single-instruction bodies and stalled tails |
| `infer.py` | Lengths for forms that occur only mid-stream, by tiling enumeration |
| `operands.py` | Operand-field derivation |
| `audit.py` | Fails if any table entry is contradicted by direct single-instruction evidence |
| `corpus.py` | The 534-shader corpus |
| `shaderbuild.py` | Cached Metal toolchain build |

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
