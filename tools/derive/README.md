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

Pending confirmation through the fixed harness; each was first observed with an
independent checker on an M4 Max.

- **`fmul` against `fadd` is one bit**: byte 98, bit 0 (`1c` -> `1d`). Seen in
  three separate builds, including as the base of an unrelated probe.
- **Subtraction is add-with-negated-source.** `a-b` and `a+(-b)` are
  byte-identical over all 120 bytes; the opcode stays `1c`.
- **Negate is a general source modifier**, byte 101 bit 3 (`c0` -> `c8`), not
  something specific to subtraction — it appears on multiply as well, in
  `a*(-b)` and `(-a)*b`.
- **`min`/`max` signedness is byte 100 bit 1**, and **bit 0 separates min from
  max**: signed min `07`, unsigned min `05`, signed max `06`, unsigned max `04`.

Held as a model rather than a fact: bytes 97 and 99 look like the two source
register slots, with the negate applying to whatever occupies byte 99. It is
self-consistent across every form measured, but identifying *which* register
each value sits in is an inference from slot consistency rather than something
observed, and it needs the load-correlation step above before it belongs in the
trail.
