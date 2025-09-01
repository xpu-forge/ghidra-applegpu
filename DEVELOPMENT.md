# Development Guide

## Project Structure

```
data/languages/
  applegpu.ldefs          Language definitions (processor variants)
  applegpu.cspec          Compiler spec (data types, calling convention)
  applegpu.pspec          Processor spec (PC, SR names)
  applegpu_g13.slaspec    G13 main spec (includes all .sinc files)
  applegpu_base.sinc      Registers, tokens, address spaces, pcodeops
  applegpu_alu.sinc       Integer ALU instructions
  applegpu_float.sinc     Float ALU instructions
  applegpu_flow.sinc      Control flow (exec mask, branches, stop)
  applegpu_memory.sinc    Device/local/stack load/store, atomics
  applegpu_texture.sinc   Texture sample/load, image write

src/main/java/applegpu/
  AppleGpuLoader.java     Mach-O + fat binary loader
  AppleGpuAnalyzer.java   SR annotation + force disassembly
```

## Adding a New Instruction

1. Identify the opcode, length, and L-bit behavior from `applegpu.py`
2. Add the constructor to the appropriate `.sinc` file
3. Define both short (L=0) and long (L=1) forms if applicable
4. Add P-code semantics (or use `pcodeop` for opaque operations)
5. Test against `applegpu.py` disassembly output

## Sleigh Tips

- Fields must be in the correct token (matched by instruction length)
- All tokens in a multi-token instruction must be consumed
- Use subtables for complex operand decoding (ALU source fields)
- The catch-all `UNKNOWN` constructor prevents decompiler errors
- GPU control flow ops need empty/opaque P-code to avoid branch elimination

## Validation

```bash
# Disassemble with applegpu.py (ground truth)
python3 applegpu.py disassemble shader.bin

# Compare against Ghidra's output for each test binary
```

## ISA References

- `applegpu.py` lines ~150-6000: instruction class definitions
- `agx_opcodes.py` (Mesa): clean opcode enum
- `agx_pack.c` (Mesa): bit-field packing logic
