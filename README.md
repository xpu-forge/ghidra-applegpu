# ghidra-applegpu

Ghidra processor module for **Apple GPU (AGX)** — disassembly and decompilation
of native Metal GPU shader binaries.

This is the first public Ghidra module for Apple GPU code.

## Supported Hardware

| Generation | Codename | Chips | GPU |
|---|---|---|---|
| **G13** | Tonga | A14, M1/Pro/Max/Ultra | AGX G13G |
| G14 | Staten | A15, A16, M2/Pro/Max/Ultra | AGX G14G |
| G15/G16 | — | A17 Pro, M3/Pro/Max/Ultra | AGX G15/G16 |

**Primary target:** G13 (M1/A14) — best documented via
[dougallj/applegpu](https://github.com/dougallj/applegpu) and Asahi Linux RE.

## Supported Binary Formats

- **Metal Binary Archive** — Fat binary container (magic `0xCBFEBABE`) wrapping
  Mach-O 64-bit GPU dylibs with native machine code
- **Mach-O GPU dylib** — Standalone `cputype = 0x1000013` binaries
- **Raw GPU binary** — Extracted shader code (bare instruction bytes)

> **Note:** Standard `.metallib` files contain LLVM bitcode (AIR), not native
> code. These are JIT-compiled at pipeline creation time and cannot be
> disassembled by this module.

## Features

- Variable-length instruction decoding (2-12 bytes)
- 128 GPR + 256 uniform register file
- Integer ALU: `iadd`, `isub`, `imad`, `mov_imm`, `get_sr`
- Float ALU: `fadd`, `fmul`, `ffma`, `funop` (rcp, rsqrt, sin, log2, exp2, ...)
- Float16: `hadd`, `hmul`, `hfma`
- Control flow: `if_icmp`, `else_icmp`, `while_icmp`, `pop_exec`, `stop`
- Memory: `device_load`, `device_store`, `stack_load`, `stack_store`
- Texture: `texture_sample`, `texture_load`, `image_write`
- Special register annotation (threadIdx, blockIdx, etc.)
- Mach-O GPU dylib loader with section parsing
- Force-disassembly for divergent GPU control flow

## Building

Requires [Ghidra](https://ghidra-sre.org/) 11.0+ and JDK 17+.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
gradle buildExtension
```

The extension ZIP will be in `dist/`.

## Installation

1. Open Ghidra
2. **File → Install Extensions**
3. Click **+** and select the ZIP from `dist/`
4. Restart Ghidra

Or for development, symlink into Ghidra:
```bash
ln -s $(pwd) $GHIDRA_INSTALL_DIR/Ghidra/Processors/AppleGPU
```

## Usage

1. Import a Metal Binary Archive or extracted GPU binary
2. Ghidra auto-detects the format via the loader
3. Select **AppleGPU G13** as the language
4. Analyze — the Apple GPU Analyzer annotates special registers and
   force-disassembles divergent paths

## Generating Test Binaries

```bash
# Compile Metal shader to binary archive (requires macOS + Xcode)
xcrun metal -c kernel.metal -o kernel.air
xcrun metallib kernel.air -o kernel.metallib
# Then use Metal API to create MTLBinaryArchive for native code

# Or extract from existing binary archive:
# See dougallj/applegpu compiler_explorer_tools/metal-archive-extractor.cpp
```

## References

- [dougallj/applegpu](https://github.com/dougallj/applegpu) — Python
  disassembler/emulator, primary ISA reference (BSD-3-Clause)
- [Mesa Asahi compiler](https://gitlab.freedesktop.org/mesa/mesa/-/tree/main/src/asahi/compiler) —
  Production AGX shader compiler (MIT)
- [Apple GPU ISA docs](https://dougallj.github.io/applegpu/docs.html) —
  Online instruction reference
- [Alyssa Rosenzweig's blog](https://rosenzweig.io/) — Architecture deep-dives

## License

MIT
