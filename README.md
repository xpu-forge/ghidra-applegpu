<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# ghidra-applegpu

Ghidra processor module for **Apple GPU (AGX)** — disassembly and decompilation
of native Metal GPU shader binaries.

Apple ships no GPU disassembler and no ISA documentation, so everything here
is reverse-engineered; what each claim rests on is recorded rather than
asserted.

## Supported Hardware

| Generation | Codename | Chips | Status |
|---|---|---|---|
| **G13** | Tonga | A14, M1 / Pro / Max / Ultra | Modelled. Measured at **18.8% exact operand-level agreement** with the community reference — see below |
| **G14** | Staten | A15, A16, M2 / Pro / Max / Ultra | Shares the G13 grammar. No G14-specific encodings are modelled |
| **G15** | — | A17 Pro, M3 / Pro / Max | A mnemonic-only grammar generated from Mesa's `AGX2.xml`. **Not validated for G15 silicon — see below** |
| **G16** | — | A18, M4 / Pro / Max | A grammar generated from the derived decoder in `tools/derive/agx_decode.py`. Frames all thirteen real M4 binaries with 0 UNKNOWN — see below |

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
- **G15: unvalidated against its own silicon.** Its grammar is generated from
  Mesa's `AGX2.xml` and reproduces that model exactly (555/555 mnemonics and
  lengths). But "AGX2" is Mesa's second-generation *model of the ISA*, not GPU
  generation two: a decoder written purely for the G13 (M1) generation decodes
  Mesa's entire AGX2 corpus with 100% length agreement. Real M4-class shader
  code is decoded by **neither** community reference at any alignment, so the
  G15-era encoding is not publicly modelled and this variant does not claim to
  decode it.
- **On real M4-class shader bodies, the G13/G14 grammar leaves roughly 61% of
  the instruction stream undecoded**, coming back UNKNOWN. That number used to
  read 3.2%, because 45 placeholder constructors with invented names, guessed
  lengths and empty semantics had been added to absorb exactly those bytes.
  They have been withdrawn. The figure is a property of the G13-era grammar
  applied to hardware two generations later, and it is what the G16 variant
  below exists to answer.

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

  **This is now the G16 grammar.** `applegpu_derived.sinc` is generated from
  `agx_decode.py` — 22086 constructors, every mnemonic taken from the decoder
  rather than written by hand — and `applegpu_g16.slaspec` includes it and
  nothing else. Swept through Ghidra over the thirteen real binaries it decodes
  501 instructions and 4110 bytes with **0 UNKNOWN**. The constructors carry
  operand fields but opaque `agx_op()` p-code, so this buys structure and
  dataflow, not semantics.

  It does not touch the G13 figure above: G13 keeps the hand-written grammar,
  and the two are separate languages that share only the pspec and cspec.

  **Those figures are measured on extracted shader bodies, not through the
  loader.** A Metal Binary Archive nests one Mach-O inside another, and the
  loader mapped the outer level for some time — so the grammar decoded
  perfectly while importing an archive in Ghidra produced a single `UNKNOWN`.
  Fixed, and covered by `tests/test_loader_end_to_end.py`; importing a real
  archive now yields the whole shader. See
  [`docs/VALIDATION.md`](docs/VALIDATION.md) §3.3.3.

A low UNKNOWN count is not evidence of correct decoding, and this module is a
worked example of why — in both directions. G16 reaches 0 UNKNOWN on real M4
code, and that figure is circular by construction, because its grammar is
generated from the decoder the measurement scores against;
[`docs/VALIDATION.md`](docs/VALIDATION.md) §3.3.2 says so before it says
anything else. See [`docs/VALIDATION.md`](docs/VALIDATION.md) for the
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

### Instruction Decoding (G13 grammar)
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
Every pass recognises both grammars — the G13 spellings (`device_load`,
`threadgroup_barrier`) and the derived G16 ones (`load`, `barrier`, `tg.load`).
Matching only the first set is a bug this module shipped with: on an M4 binary,
which loads G16, four of these passes annotated nothing while reporting success.

- Special register annotation, taken from the name the grammar rendered and
  labelled with the CUDA equivalent (`thread_position_in_grid.x` → `globalIdx.x`)
- Memory operation annotation (global / threadgroup / stack / atomic)
- Execution mask flow annotation (push/flip/pop/reconverge)
- Cross-lane operation annotation (`simd_shuffle_down`, `quad_fmax`, …)
- Kernel prologue detection
- Force-disassembly for divergent GPU control flow
- Wait/barrier/stop comments, which say when the barrier's memory flags are
  *not* established rather than guessing a scope

### Multi-Generation
- G13, G14, G15 and G16 language variants are declared in `applegpu.ldefs`.
  All four build clean under `sleigh -l` (zero "cannot be distinguished").
- **G13** is the hand-written grammar and the only one with operands and
  p-code. **G14** shares it; no G14-specific encoding is modelled.
- **G15** carries a grammar generated from Mesa's `AGX2.xml` by
  `scripts/gen_agx2_sleigh.py`. It is mnemonic-only — every constructor is
  `:mnemonic is <bits> { agx2_op(); }`, with no operands and no semantics — and
  the model it transcribes is a G13/G14-era one despite the file's name. It
  carries Mesa's MIT notice obligation; see
  [`NOTICE.md`](NOTICE.md) and [`docs/VALIDATION.md`](docs/VALIDATION.md) §1–2.
- **G16** carries `applegpu_derived.sinc`, generated from the derivation in
  `tools/derive/`. 22086 constructors, operand fields on 22051 of them, opaque
  `agx_op()` p-code throughout. It does not include the G15 grammar file.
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
- **G15 is not validated for the silicon it is named after**, and no publicly
  available model decodes real M4-class code. See §2 of the same document.
  G16 is the answer to that gap and is validated differently — against Apple's
  own compiler output rather than against a reference — which is a weaker
  guarantee than a vendor disassembler and a stronger one than agreement with
  a model that does not decode the hardware at all.
- **P-code is approximate.** A 16-bit half-register destination writes four
  bytes of p-code where the hardware writes two, because SLEIGH permits one
  export size per table. Most memory and texture operations are opaque
  `agx_*` p-code ops rather than modelled semantics.
- **Only one fat slice is loaded.** `AppleGpuLoader` picks the slice whose
  `cpusubtype` matches the chosen GPU family, falling back to the first valid
  one, and logs every slice it saw with the reason. The others are not loaded,
  so a multi-architecture archive shows one architecture per import.
- **Vertex and fragment shaders load but do not decode.** A render archive's
  `__TEXT,__vertex` and `__TEXT,__fragment` are mapped, named and given entry
  points, and then the derived grammar stalls on them: its corpus is entirely
  compute kernels, so render code reaches encodings it has never seen. They come
  back as `UNKNOWN` rather than as plausible wrong answers. See
  [`docs/VALIDATION.md`](docs/VALIDATION.md) §3.3.3.
- **No ray-tracing, mesh / task shading, or matrix-cooperative instructions
  are modelled.** Earlier releases carried constructors that claimed to; they
  were opcode assignments chosen by hand, and have been withdrawn.
- **The derived grammar names under half of what it frames.** `tools/derive/`
  frames every byte of the thirteen real binaries, and 150 of the 501
  instructions it decodes (30%) still render as a placeholder such as
  `math?b1=0x00,b6=0x08` rather than a named operation. Roughly 32% of the bits
  in those binaries are placed by a rule the encoder can state; the rest are
  carried through unmodelled. That makes G16 useful for framing and dataflow
  reasoning over a shader, and not yet a readable disassembly.
- **Regression coverage.** `tests/test_agx2_corpus.py` drives
  `analyzeHeadless` over Mesa's 555-case AGX2 test corpus and gates the AGX2
  grammar on base-mnemonic match. The corpus is not in this repository: the
  test reads it from a Mesa checkout named by `MESA_DIR` and skips without
  one (see `DEVELOPMENT.md`). The operand-level harness under
  `scripts/validation/` is run by hand; wiring it into CI needs a Ghidra
  runner and a checkout of the reference decoder.

## Building

Requires [Ghidra](https://ghidra-sre.org/) and a JDK it supports. CI builds
against Ghidra 12.1.3 on JDK 21. The release workflow builds one zip against
Ghidra 12.1.3 (JDK 21) and one against Ghidra 12.2 (JDK 25). An extension zip
loads only in the Ghidra version it was built for.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
"$GHIDRA_INSTALL_DIR/support/sleigh" -a data/languages   # compile the grammars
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
2. Select **AppleGPU G13** (or G14/G15/G16) as the language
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

Third-party notices are in [`NOTICE.md`](NOTICE.md), and which grammar came
from where is in [`PROVENANCE.md`](PROVENANCE.md). In short: the G15 grammar is
generated from Mesa's `AGX2.xml` (MIT), the G13/G14 grammar was built with
dougallj/applegpu as ground truth (BSD-3-Clause, acknowledged there as a
precaution since per-encoding provenance was not recorded), and the G16 grammar
is generated from `tools/derive/`.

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
