# Development Guide

## Project Structure

```
data/languages/
  applegpu.ldefs            Language definitions (G13, G14, G15, G16 variants)
  applegpu.cspec            Compiler spec (data types, calling convention)
  applegpu.pspec            Processor spec (PC, SR rename annotations)
  applegpu_g13.slaspec      G13 (M1/A14) main spec
  applegpu_g14.slaspec      G14 (M2/A15/A16) — extends G13
  applegpu_g15.slaspec      G15 (M3/A17) — includes applegpu_agx2.sinc only
  applegpu_g16.slaspec      G16 (M4/A18) — includes applegpu_derived.sinc only
  applegpu_agx2.sinc        GENERATED from Mesa's AGX2.xml; mnemonic-only.
                            Carries Mesa's MIT notice obligation -- see
                            NOTICE.md
  applegpu_derived.sinc     GENERATED from tools/derive/agx_decode.py; 22086
                            constructors, operand fields, opaque agx_op() pcode
  applegpu_base.sinc        Registers, tokens, address spaces, subtables, pcodeops
  applegpu_alu.sinc         Integer ALU: iadd, imad, bfi, bitop, convert, icmpsel, mov, get_sr
  applegpu_float.sinc       Float ALU: fadd, fmul, ffma, funop (12 variants), fcmpsel, half-precision
  applegpu_flow.sinc        Control flow: exec mask stack, branches, calls, stop, wait, barriers
  applegpu_memory.sinc      Memory: device/local/stack load/store, atomics, uniform_store
  applegpu_texture.sinc     Texture: sample/load, image write, tile ops, iter, sample_mask, zs_emit

src/main/java/applegpu/
  AppleGpuLoader.java       Mach-O + fat binary loader with multi-gen support
  AppleGpuAnalyzer.java     SR annotation, memory/flow comments, force-disassembly, kernel detection

scripts/
  Python:  decode_coverage, compare_disasm, extract_metal_archive, divergence_analysis,
           memory_patterns, texture_analysis, register_pressure, analyze_shader
  Java:    AppleGpuShaderInfo, AppleGpuAnnotateSR, AppleGpuForceDisassemble (Ghidra scripts)
  Shell:   compile_test_shaders.sh
  Swift:   generate_binary_archive.swift

tools/derive/               Encoding-derivation harness (see its README)
  agx_decode.py             The derived decoder: framing, lengths, operand fields
  corpus.py                 534-shader corpus across float / half / int / uint
  shaderbuild.py            Cached Metal toolchain build (38s cold, 0.05s warm)
  coverage.py               Tiling, dataflow consistency and operand validity
  harvest.py / infer.py     Length derivation; operands.py for operand fields
  audit.py                  Fails if a table entry contradicts direct evidence

test/metal/                 13 Metal shader source files
test/kernels/               Pre-compiled GPU binaries (populated by compile_test_shaders.sh)
```

## Encoding Architecture

Apple GPU instructions use **variable-length encoding** (2-12 bytes, 2-byte aligned):

```
Bits [0:5/7]  — Opcode (6 or 8 bits)
Bit  [15]     — L-bit: 0=short form, 1=long form
Bits [7:14]   — Destination: cache(0), size>=32(1), size==64(2), reg<<2
Bits [16:27]  — Source A: 6-bit value, 4-bit type, 2-bit modifier
Bits [28:39]  — Source B: same layout
Bits [40:51]  — Source C: same layout (8+ byte instructions)
Extension     — 2-bit per-source extensions packed in upper bytes
```

Source type encoding (high 2 bits):
- `00` = immediate (8-bit, zero-extended)
- `01` = uniform register
- `10` = GPR 16/32-bit
- `11` = GPR 64-bit (register pair)

Float source modifiers: `00`=none, `01`=abs, `10`=neg, `11`=neg(abs)

## Adding a New Instruction

> **Which workflow you are in matters, and the two must not be mixed.**
>
> The steps below are for the **hand-written G13/G14 grammar**, and they lean
> on the community reference decoder (dougallj/applegpu: `applegpu.py`,
> `agx_opcodes.py`) as ground truth. That is legitimate here -- the G13 figures
> in `docs/VALIDATION.md` §3.1 are explicitly *agreement with that reference*
> -- but it means anything derived this way carries that lineage.
>
> **`tools/derive/` uses a different method, and these steps do not apply to
> it.** Encodings there are derived by minimal-pair differential compilation
> against Apple's own toolchain. See `tools/derive/README.md` and
> `PROVENANCE.md`.

1. Find the opcode in `applegpu.py` (InstructionDesc subclass) or `agx_opcodes.py`
2. Note: opcode byte, instruction sizes (short, long), operand descriptors
3. Add constructor to appropriate `.sinc` file:
   ```sleigh
   :mnemonic dst_reg48, srcA48, srcB48 is opc8_48=0xNN & Lbit48=0 & dst_reg48 & srcA48 & srcB48 {
       dst_reg48 = srcA48 + srcB48;  # or use pcodeop for opaque ops
   }
   ```
4. Add both short (L=0) and long (L=1) forms
5. Use `define pcodeop` for operations Ghidra can't model (texture, exec mask)
6. Test: disassemble a binary containing the instruction, compare with `applegpu.py`

## Adding a New GPU Generation

1. Create `applegpu_gNN.slaspec` that includes all shared `.sinc` files
2. Add generation-specific instructions after the includes
3. Add `@define GNN ""` for conditional compilation if needed
4. Add entry to `applegpu.ldefs`
5. Add LoadSpec to `AppleGpuLoader.java`

## Sleigh Tips

- Fields must be in the correct token (matched by byte length)
- All tokens in a multi-token instruction must be consumed
- Use subtables for complex operand decoding
- The `UNKNOWN` catch-all prevents decompiler "unable to resolve" errors
- GPU exec mask ops need opaque P-code (`define pcodeop`) to avoid branch elimination
- `f+` and `f*` are Sleigh's float arithmetic operators

## Validation Workflow

```bash
# 1. Compile test shader
xcrun metal -c test/metal/saxpy.metal -o /tmp/saxpy.air
xcrun metallib /tmp/saxpy.air -o /tmp/saxpy.metallib
swift scripts/generate_binary_archive.swift /tmp/saxpy.metallib /tmp/saxpy.archive

# 2. Extract native code
python3 scripts/extract_metal_archive.py /tmp/saxpy.archive test/kernels/

# 3. Check decode coverage
python3 scripts/decode_coverage.py test/kernels/slice0___compute.bin

# 4. Disassemble with applegpu.py (ground truth)
python3 /path/to/applegpu/applegpu.py disassemble test/kernels/slice0___compute.bin > /tmp/ref.txt

# 5. Compare with Ghidra output
python3 scripts/compare_disasm.py /tmp/ghidra.txt /tmp/ref.txt
```

## Running the derivation harness

Separate from the SLEIGH workflow above. Needs macOS, the Metal toolchain and a
real GPU — `MTLBinaryArchive` will not serialise without one. Builds are cached,
so only the first run pays the compile cost.

```bash
python3 tools/derive/coverage.py --verbose   # decode measurement + failure worklist
python3 tools/derive/audit.py                # table entries vs direct evidence; non-zero on conflict
python3 tools/derive/harvest.py              # lengths from single-instruction bodies
python3 tools/derive/infer.py                # lengths for mid-stream-only forms
pytest tests/test_end_to_end.py -v           # pins the corpus at 534/534
```

## Measuring the SLEIGH grammar against the derived decoder

Needs a Ghidra install and a *private copy* of it to install the module into;
no GPU or Metal toolchain. `scripts/validation/testenv.sh` creates everything
else — the module skeleton and its `Module.manifest`, the extracted shader
bodies, the run lock. See docs/VALIDATION.md §3.3.1 and §5.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
cp -a "$GHIDRA_INSTALL_DIR" /tmp/ghidra-test    # must not be the install itself
export GHIDRA_TEST_INSTALL=/tmp/ghidra-test

scripts/validation/sweep_shaders.sh data/languages G13 sweep_g13.txt
python3 tools/derive/grammar_agreement.py sweep_g13.txt   # categorised breakdown
pytest tests/test_grammar_agreement.py --runslow          # the same, as a gate
```

Every figure the breakdown prints except the UNKNOWN and no-decode rates
becomes circular once the grammar is generated from `tools/derive/`: it then
compares a grammar with the tables it was built from. Report it as agreement,
not as validation.

`audit.py` exists because an aggregate search twice overwrote a length that had
direct single-instruction evidence behind it, once silently breaking a form that
had previously decoded. **Direct evidence outranks an aggregate score**; run it
after any table change.

## Mesa's AGX2 test corpus (`MESA_DIR`)

The G15 corpus test (`tests/test_agx2_corpus.py`), the foreign-code control in
`tests/test_noisefloor.py`, `scripts/validation/dump_corpus.sh` and the G15
generator `scripts/gen_agx2_sleigh.py` use Mesa's AGX2 files. They are
MIT-licensed Mesa sources and are not part of this repository. Point `MESA_DIR`
at the root of a local Mesa checkout:

```bash
git clone --depth 1 https://gitlab.freedesktop.org/mesa/mesa.git /path/to/mesa
export MESA_DIR=/path/to/mesa
# corpus:  $MESA_DIR/src/asahi/isa/test/cases.txt
# model:   $MESA_DIR/src/asahi/isa/AGX2.xml and isa.py
```

Without `MESA_DIR` those tests skip and the scripts exit with a message.
`MESA_CASES` (a direct path to `cases.txt`) and `MESA_ISA_DIR` (a direct path
to `src/asahi/isa`) still override it for the two scripts.

## ISA References

**These are for the SLEIGH grammar only.** `tools/derive/` uses its own
method; see its README.

| Source | What to use it for |
|---|---|
| `applegpu.py` lines 2496-6078 | Instruction class definitions with bit patterns |
| `agx_opcodes.py` | Clean opcode enum with encoding values |
| `agx_pack.c` | Authoritative bit-field packing logic |
| `agx_compiler.h` | Instruction IR definitions |
| [ISA docs](https://dougallj.github.io/applegpu/docs.html) | Human-readable reference |
