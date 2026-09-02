# Deriving AGX encodings by differential compilation

Apple publishes no GPU disassembler, no ISA reference and no encoding tables.
There is therefore nothing to decode a word *against*, which is why community
models of this ISA exist at all.

Generating a grammar from one of those models produces a high agreement score
that means very little: it measures transcription fidelity against the model it
was generated from, not agreement with the hardware. This directory takes the
other route.

## The method

We do not have a disassembler, but we do have Apple's compiler. So rather than
decode a word and check it, we emit a known instruction and observe which bits
move.

Compile two shaders differing in exactly one semantic element -- `a + b` against
`a - b`, `float` against `half`, one source register against another -- and diff
the resulting native instruction stream. The bits that changed encode that
element, because nothing else about the program changed. Repeat across the
operand space and the field map falls out.

## The pipeline

Native AGX code is not what `metallib` produces -- that is AIR, which is LLVM
bitcode. Native code only appears when a metallib is compiled for a specific
device through `MTLBinaryArchive`, which is why this must run on Apple Silicon:

    .metal  --xcrun metal-->  .air  --xcrun metallib-->  .metallib
            --generate_binary_archive.swift (real GPU)-->  binary archive
            --agx_extract.py-->  native instruction bytes

The last step is less obvious than it looks. The archive is a fat container;
the native slice is `CPU_TYPE_APPLEGPU` (0x1000013), and its `__TEXT,__compute`
section is **not** instructions -- it is a nested Mach-O, and the code is
`__TEXT,__text` inside that. Selecting on section name is unsafe, because four
metadata sections at the nested level are also called `__compute`; the reliable
test is segment `__TEXT`, section `__text`, with `S_ATTR_PURE_INSTRUCTIONS`.

Getting this wrong is the failure this whole exercise is meant to avoid. The
outer section is roughly 1700 bytes of container header, load commands and four
metadata blobs around 120 bytes of actual code, and those blobs vary with the
program -- so diffs of it look like a restructured program rather than metadata
noise, and read as a plausible result. `agx_extract.py` raises rather than
returning nothing, because a silent empty result is how that goes unnoticed.

`minpair.py` drives all of it and diffs the results.

## Running a probe

    python3 tools/derive/minpair.py probe tools/derive/probes/alu_op.yaml
    python3 tools/derive/minpair.py report

A probe is a base shader with one placeholder plus a list of substitutions.
Shaders read and write device memory so the compiler cannot fold the operation
away or hoist it out; the substituted element should be the only thing that
differs between builds.

`align_and_diff` reports the span between the longest common prefix and suffix
rather than a raw byte diff, because the compiler may place the instruction at
a different offset in the two builds. When the two spans are the same length,
the changed bit indices are reported directly.

A probe spec needs a `base_substitute`: the value to put in place of the
placeholder to build the reference shader. The template is not valid Metal on
its own, so compiling it verbatim fails before any variant is built.

## Reading a result

A **small fixed bit-set** is what you want -- `fadd` against `fmul` moving a
single bit at a fixed offset is as clean as this method gets, and is the kind
of fact the provenance trail exists to hold.

A **length change** means the compiler emitted a different number of
instructions -- `fdiv` expands into a sequence rather than swapping an opcode.
That is not an encoding fact; tighten the probe or drop that variant.

**Identical output** means the substitution did not survive to the machine
code. The usual cause is dead-code elimination: if only one of several
candidate values reaches the expression, the others are removed and the
survivor is allocated the same register every time. Every value has to stay
live for a register probe to measure anything.

A **large changed region** is ambiguous, and the ambiguity matters. It can mean
the compiler restructured the program, in which case the result is worthless;
or it can mean the probe legitimately changed several instructions at once, as
varying an operand's width changes the load, the operation and the store
together. Distinguish them before recording anything: a systematic pattern
repeating across parallel slots is the second case, scattered unrelated change
is the first.

## The provenance trail

Every run appends to `derived/provenance.jsonl`: one record per established
fact, carrying the probe that established it and the observed deltas.

That file is the point of the exercise. The first question anyone will ask of a
claim about an undocumented ISA is "how do you know?", and the answer has to be
a specific experiment with a specific observed delta. A field position with no
record in that file is not established, and should not appear in the grammar.

## Comparing with the community models

Agreement with dougallj/applegpu and Mesa's AGX model is measured as a separate
step and published as a *result*. Say which references you have read, and when.

## What the method can and cannot reach

It measures well when one semantic change forces one encoding change. An
operation selector, a source modifier, an operand width: the compiler has no
choice but to emit the difference, so the difference is the encoding.

It does not reach register fields. Asking for a different register asks the
compiler to re-solve allocation, and it is free to answer by moving other
things — measured, one such variant moved 16 bits across 57 bytes and reordered
its tail, another changed the program length. `probes/README_src_reg.md`
records both withdrawn attempts and the reason.

It also does not reach anything without a hardware instruction behind it.
Integer division and shift both expand into software sequences, so a probe
built on them reports a length change and no field. Prefer operations you can
be confident lower to one instruction — `min`/`max` rather than `/`.

## Facts established so far

Each was observed on an M4 Max by minimal-pair or load-correlation.

**Instruction framing.** The stream tiles exactly, with nothing left over,
across eight builds at three lengths (120, 140, 156 bytes):

    0x67  load    14 bytes
    0x09  ALU      6 bytes  (8 for FMA)
    0xe7  store   14 bytes
    0x0e  end      4 bytes

This is a description of the shapes tested, not a general framing rule. One
build carries `29` in ALU byte[0] rather than `09`, and the 6-vs-8 length rule
is a heuristic that did not survive it.

**Opcode is ALU byte[2]** -- `1c` fadd, `1d` fmul, `1e` fma -- and it is
*instruction-relative*. An earlier note here recorded it as "byte 98", which
was only where a single-ALU shader happened to place it; the same `1c`/`1d`
single-bit difference sits at byte 118 in the longer chain builds.

**Subtraction is not an opcode.** `a-b` and `a+(-b)` are byte-identical over
all 120 bytes; the opcode stays `1c`.

**Negate is a general source modifier**, ALU byte[5] bit 3 -- not specific to
subtraction. It appears on multiply too, in `a*(-b)` and `(-a)*b`.

**Source registers: ALU source field == load destination field with bit 0
set.** Exact in every build. Destinations observed `00 04 06 08 0a`, sources
`01 05 07 09 0b`. This replaces an earlier model that read `01` and `05` as two
encodings of one register -- they are simply the registers `a` and `b` were
loaded into. Every ALU source across eight builds now resolves to a named
variable with nothing unresolved.

**`min`/`max`**: byte 100 bit 1 is signedness, bit 0 separates min from max --
signed min `07`, unsigned min `05`, signed max `06`, unsigned max `04`.

**The load's argument-table slot is a dense index in ascending binding order,
not the raw buffer index.** Binding to `buffer(3)`/`buffer(4)` still yields
slots `01` and `02`; binding `a` to `buffer(2)` and `b` to `buffer(1)` yields
`02` and `01`. Worth knowing before anyone reads that byte as a binding number.

## Not established

**The ALU destination field.** The obvious hypothesis was byte[4], and a probe
built to confirm it -- keeping a value live past the first add so the temporary
cannot reuse its register -- refuted it instead. In `((a+b)*c)+a` the first ALU
reads `29 05 2c 81 00 c0`: byte[4] is still `00` with `a` live, and byte[3] is
`81`, whose bit 7 does not fit the source encoding.

**`a+a` is not usable as a probe.** The compiler strength-reduces it to an
immediate form (106 bytes, opcode `15`), so it never emits a two-register add.

**`a+(b*c)` contracts to a single 8-byte FMA** rather than two instructions.
That is a finding in itself and needs its own probe.
