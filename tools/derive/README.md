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

Each was observed on an M4 Max by minimal-pair or load correlation, and every
figure below has been reproduced through the harness rather than only by a
side checker.

**Instruction framing.** The stream tiles exactly, with nothing left over,
across eight builds at three lengths:

    0x67 / 0xe7   load / store   14 bytes
    xxxx1001      ALU             6 bytes, or 8 when (byte[2] & 0x0f) == 0x0e
    0x0e          end             4 bytes

An ALU instruction is any byte whose **low nibble is 9**. An earlier version of
this file listed 0x09 and 0x29 as the two ALU starts, which is why the decoder
failed under register pressure: byte[0] walks 09, 29, 39, 49, 59, 69, and that
progression is the destination register climbing rather than an unknown form.

There is also a **4-byte ALU form**, used when both sources are temporaries --
no modifiers to encode, so the flag bytes are dropped.

**The "unidentified 0x54 form" does not exist.** It was this decoder sizing
every ALU at 6 or 8 bytes, so on a 4-byte instruction it swallowed the
following store's `0xe7` and landed in the store's interior. 0x54 is a byte
inside a store. The only class still outside the framing is 0x02 (min/max).

**Length is not determined by byte[2].** Its low nibble predicts length across
a 39-build sweep -- `_9`->4, `_d`->6, `_e`->8, `_c`->6 -- with one measured
exception: `49 07 3c 09 01 08 02 80` is a `3c` at length 8, in the only valid
tiling of its stream. The real length field is not established, so `_c` is
treated as ambiguous rather than assumed. This bears directly on the SLEIGH
module: a linear disassembler keyed on byte[2] will mis-tile that case.

**Source operands.** `selector = src & 0x7e`; bit 0 is a register tag and
**bit 7 marks an operand still live after the instruction**. The bit follows
the variable that gets reused, not a fixed slot: holding the expression shape
constant and varying only which input is read again later moves it, and the
loads swap with it.

**A source selector equals the destination field of the load that produced it,
with bit 0 set.** Exact in every build -- destinations `00 04 06 08 0a`,
sources `01 05 07 09 0b`. This is what lets an operand be traced to a named
variable without ever asking the compiler to reallocate.

**ALU byte[2] is an opcode plus three flags**, not an opcode alone:

    & 0x07   opcode -- 4 fadd, 5 fmul, 6 fma
    bit 3    source 0 is its last use
    bit 4    source 1 is its last use
    bit 5    result feeds another ALU rather than the store

This subsumes an earlier entry here. fadd and fmul do differ by one bit, but
the fact is that the opcode is `byte[2] & 7` and they are 4 and 5; "one bit"
was the symptom. It also accounts for every value seen -- `1c 2c 3c 34` all
decode to opcode 4, `1d 3d` to 5, `1e` to 6 -- where reading the whole byte as
an opcode would have made them four different instructions.

**Subtraction is not an opcode.** `a-b` and `a+(-b)` are byte-identical over
all 120 bytes.

**Negate is a general source modifier**, ALU byte[5] bit 3, appearing on
multiply as well as add.

**min/max are a different instruction class.** They begin 0x02, not 0x09/0x29,
and their selector is **byte[4]** -- byte[2] is a constant `1e` across all four
forms, so reading it as an opcode under the rule above would wrongly report
`fma`. Within byte[4]: bit 0 min(1)/max(0), bit 1 signed(1)/unsigned(0), bit 2
constant. An earlier entry gave this as "byte 100", which was only where a
single-instruction shader placed it -- the same absolute-offset error this file
already had to correct once for fmul.

**The load's argument-table slot is a dense index in ascending binding order**,
not the raw buffer index. `buffer(3)`/`buffer(4)` still yield slots `01`/`02`;
binding `a` to `buffer(2)` and `b` to `buffer(1)` yields `02`/`01`.

**ALU destination is `(byte[0] >> 4) * 2`**, with the low nibble identifying
the ALU class. Measured for `00` (13 builds), `04` (22), `06` (8) and `08`,
counting a value as confirmed only when a later instruction actually reads the
register the rule predicts, and only over uniquely-tiled builds. `0a` and above
remain extrapolated from the monotonic pressure series.

`08` is worth a note, because it distinguishes two different reasons a value
can sit unconfirmed. It was invisible until the FMA third operand was
established, because the instruction that reads it reads it through `byte[5]`.
That was a specific missing fact, not the labelling boundary below. `0a` is the
boundary: it appears as a destination, but every shape that pushes allocation
that high gets reassociated before anything reads it.

**In the 8-byte FMA, `byte[5]` is the third source**, carrying the raw register
field with no bit-0 tag -- 12/12 across the sweep, naming a register a load or
an earlier ALU actually wrote. **`byte[4]` bit 4 negates it**: `(a*b)+c` has
`81`, `(a*b)-c` has `91`, and the same bit separates `(a*b)+(c-d)` from
`(a*b)-(c-d)`. `byte[7]` varies over `20`, `28`, `c0` and is not established.

## Tiling ambiguity is a first-class risk

Two 4-byte ALU instructions span exactly the bytes one 8-byte ALU does, so a
greedy or backtracking decoder silently picks one and presents it as a decode.
Across a 39-build systematic sweep every stream tiled uniquely -- but
`((a+b)*(c+d)) * ((a-b)*(c-d))` admits **five** valid tilings, and an earlier
reading of that build was one arbitrary choice reported as fact. What was read
off it has been discarded.

`decode_unique` therefore raises `AmbiguousTiling` rather than returning the
first success, and `tilings()` enumerates. A self-consistent listing of an
unverified ISA is indistinguishable from a correct one, which is exactly why
the decoder must not choose.

## A limit of the method

Compiler-differential RE can establish **where a field is**, because one
semantic change forces one encoding change and the compiler has no choice but
to emit it. It cannot densely **label** a field whose values the compiler
chooses, because observing a different value means perturbing the program, and
the compiler answers by restructuring it.

Register allocation is on the wrong side of that line, and this was measured
rather than assumed. In the cleanest shape available -- a temporary consumed by
a 6-byte multiply, with a second output holding chosen inputs live -- only 1 of
7 variants isolated the temporary at all. The temporary almost always reuses a
register some load also wrote, so "the source no load produced" identifies
nothing. Raising pressure to exhaust the low registers fails for a second
reason: every shape that raises pressure also gets reassociated or fused, so
the producer/consumer pair being held fixed stops existing.

This is the same wall the withdrawn `src_reg` probe hit, and it is one finding
rather than two. `probes/README_src_reg.md` records the earlier half of it.

Where a field's values are chosen by the *hardware encoding* rather than by the
compiler -- an opcode, a modifier, a width -- the method works cleanly. Where
they are an allocator's output, it establishes the field's position and then
stops, and correlation against a decoded corpus is the technique that carries
on from there.

## Not established

**The 8-byte FMA operand layout.** The third operand's position is open. Bytes
[4] and [5] behave as a source in one build and not another -- `81` masks to a
real selector, `91` masks to `0x10` and matches no load -- so the decoder
deliberately reports only the two 6-byte-form sources rather than guessing. A
validation run that scored 10/11 was in fact 11/11: the single mismatch came
from using that unestablished layout as ground truth, not from the rule under
test.

**`a+a` is not usable as a probe.** The compiler strength-reduces it to an
immediate form (106 bytes, opcode `15`), so it never emits a two-register add.

**`a+(b*c)` contracts to a single 8-byte FMA** rather than two instructions.
That is a finding in itself and needs its own probe.
