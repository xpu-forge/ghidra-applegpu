# ghidra-applegpu

Ghidra processor module for **Apple GPU (AGX)** — disassembly and decompilation
of native Metal GPU shader binaries.

The first public Ghidra module for Apple GPU code.

## Supported Hardware

| Generation | Codename | Chips | GPU | Status |
|---|---|---|---|---|
| **G13** | Tonga | A14, M1/Pro/Max/Ultra | AGX G13G | Primary |
| **G14** | Staten | A15, A16, M2/Pro/Max/Ultra | AGX G14G | Supported |
| **G15/G16** | — | A17 Pro, M3/M4 + Pro/Max | AGX G15+ | Supported |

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
- Code sections: `__TEXT,__compute`, `__TEXT,__vertex`, `__TEXT,__fragment`, `__TEXT,__text`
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
- G13, G14, G15 variants with generation-specific opcodes
- User selects GPU generation during import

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

## License

MIT
