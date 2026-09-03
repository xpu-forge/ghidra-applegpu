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
    xxxxx001      ALU (f32)       4, 6, 8, 10 or 12 bytes -- see insn_len
    xxxxx000      ALU (f16)       same forms at half precision
    0x0e          end             4 bytes

The fixed 4-byte preamble is `?? a0 10 06`, and its first byte tracks width the
same way an arithmetic `byte[0]` does -- `0x1c` on float kernels, `0x0c` on
half. Matching the whole word made every half build fail at offset 64.

**byte[0] = (destination field << 3) | class.** The class is the **low three
bits**; bit 3 is the destination field's own low bit. The destination is
encoded exactly like a *source* field, carrying the same bit-0 width tag, so it
is not a separate encoding at all.

Decoding that field back to a register needs the width, because bit 0 is only a
tag at 32 bits:

| width | field | register |
|---|---|---|
| `f32` | odd, register with bit 0 set | `field & ~1` |
| `f16` | the register itself, may be odd | `field` |

Confirmed against two independent sources of truth -- the store's source field
for a final instruction, and a consumer's source selector for a chained one --
at **18/18 and 18/18 across both widths**, covering destinations `00`, `02`,
`03`, `04`, `05`, `06`, `08`, `0a` and `0c`.

This supersedes `(byte[0] >> 4) * 2`, which was a **float-only special case**.
It agrees at `f32` by coincidence -- `0x29 >> 4 * 2` and `(0x29 >> 3) & ~1` are
both 4 -- and at `f16` it collapses two distinct destinations onto one: `0x10`
and `0x18` are registers 2 and 3, and the consumer proves it, since in half
`(a+b)*(c+d)` the third instruction reads `03` and `02`, the two temporaries.

Reading the class from the low *nibble* has the same shape of error. `0x18 &
0x0f` is 8, which is not a class, so every chained half build raised at its
first instruction; `0x18 & 0x07` is 0, which is. Float never exposed this
because its fields are always odd, so its low nibble is always 9.

**Source fields carry the same width tag.** At `f32` a source is the producing
load's destination field with bit 0 set; at `f16` it is that field unchanged,
and load destinations run consecutively (`02 03 04`) rather than in steps of
two (`00 04 06 08 0a`). Masking with `0x7e` is therefore an `f32` rule, and
applying it to half code reports register 2 for source `03` -- plausible, and
wrong, without raising. The bit-7 live-after flag has not been observed at
`f16`; no half build so far puts a source above `0x7f`.

**The class is not purely a width field.** min/max at `0x2` covers both int and
float, distinguished inside byte[4]; and classes `0x7` and `0xf` do not put
their destination in byte[0] at all -- float `floor(a)` stores from register 0
where the rule predicts 4, and `byte[3]` is `00` in both `floor` and `exp2`,
which is a lead rather than a result.

    class 0x9   arithmetic
    class 0x2   min/max
    class 0xb   unary
    class 0x7   integer-to-float conversion        (8 bytes)
    class 0xf   floor/ceil/trunc/rint/exp2/log2/rsqrt  (10 bytes)

This supersedes two earlier entries. "An ALU is any byte with low nibble 9" was
right but partial, and "min/max are a separate class beginning 0x02" was wrong:
`0x02` is class 2 at destination 0, and `0x12` is the same instruction writing
destination 2. Reading `byte[0]` as an opcode is what made them look unrelated.

There is a **4-byte** arithmetic form, used when both sources are temporaries --
no modifiers to encode, so the flag bytes are dropped -- and a **10-byte** form
carrying source modifiers, which is what `fabs(a)+b` compiles to as a *single*
instruction.

**The "unidentified 0x54 form" does not exist.** It was this decoder sizing
every ALU at 6 or 8 bytes, so on a 4-byte instruction it swallowed the
following store's `0xe7` and landed in the store's interior.

**Instruction length:**

    class 0x2 (min/max)             ->  6
    class 0xb (unary), 0xf (math)   -> 10
    class 0x7 (convert)             ->  8
    class 0x9 (arith):
        byte[2] == 0x19                     ->  4
        byte[2] low nibble not in {c,d,e}   ->  not established
        byte[4] == 0x00                     ->  6
        byte[4] & 0x02 == 0                 ->  8
        byte[4] & 0x02, opcode == fadd      -> 10
        byte[4] & 0x02, otherwise           ->  not established

Every byte consulted lies inside the instruction and is read in order, so this
is an ordinary variable-length scheme, not lookahead.

**byte[8] is a per-operand modifier mask** -- one bit per source, set when that
source carries a modifier. `fabs(a)+b` gives `02`, `b+fabs(a)` gives `01`, and
`fabs(a)+fabs(b)` gives `03`. The conjunction is what makes it a measurement
rather than an inference.

This replaces an earlier entry claiming length came from byte[2]'s low nibble
with one "measured exception". The rule above dissolves that exception rather
than accommodating it: `49 07 3c 09 01 08 02 80` has `byte[4] == 0x01`, so it
is 8 bytes. byte[2] never encoded length -- the correlation held only in a
corpus where byte[4] happened to be `0x00`.

**byte[0]'s high nibble is the destination and nothing else.** Checked
explicitly for double duty against length, and ruled out: three of the four
observed high nibbles appear at more than one instruction length.

**Source operands.** `selector = src & 0x7e`; bit 0 is a register tag and
**bit 7 marks an operand still live after the instruction**. The bit follows
the variable that gets reused, not a fixed slot: holding the expression shape
constant and varying only which input is read again later moves it, and the
loads swap with it.

**At f32, a source selector equals the destination field of the load that
produced it, with bit 0 set.** Destinations `00 04 06 08 0a`, sources
`01 05 07 09 0b`. This is what lets an operand be traced to a named variable
without ever asking the compiler to reallocate.

**At f16 it does not.** Half sources are the load's destination field
*unchanged* (`02 -> 02`, `03 -> 03`), and load destinations are spaced
consecutively (`02 03 04`) rather than by two. So the bit 0 being read as a
register tag is width-related, and `& 0x7e` is a float-only rule.

This is a hazard rather than a gap, which is why `srcs` returns `None` at any
other width instead of a best effort: applied to half code the float rule
yields register names that are **plausible, wrong, and raise nothing**.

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

**Negate is a general source modifier**, byte[5] bit 3 -- the same bit position
in the 6-byte and 10-byte forms, so it generalises across lengths rather than
being specific to the short one, and it appears on multiply as well as add. It
does not apply to the 8-byte FMA, where byte[5] is the third source itself and
byte[4] bit 4 carries that operand's negate.

**min/max carry their operand type in byte[4]**, three bits, all measured over
six builds covering three types and two operations:

    bit 0   min (1) / max (0)
    bit 1   signed (1) / unsigned (0)
    bit 2   integer (1) / float (0)

    float min 01   float max 00
    int   min 07   int   max 06
    uint  min 05   uint  max 04

Bit 2 is why the float pair looked unlike the int pair under an earlier
two-bit reading of this byte.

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

**`byte[4]` bit 1 marks a four-byte modifier block.** Aligning each modified
form against its unmodified self shows a constant structure rather than an
opcode-dependent length:

    fadd   09 05 1c 01 00 c0          ->  ...02 00 | 00 80 02 00           6+4 = 10
    fma    09 05 1e 01 81 08 02 c0    ->  ...02 00 | 00 80 02 00           8+4 = 12
    fmul   09 05 1d 01 00 c0          ->  ...02 00 | 00 80 02 00 | 00 00   6+4+2 = 12

The *base* is opcode-dependent -- fma is 8 bytes, fadd and fmul 6, which was
already known -- and the block is a constant 4. Multiply alone carries two
further bytes, zero in every observation.

Within the block, byte 1 is a flags byte with bit 7 always set and bit 1 the
saturating-output flag (`0x80` against `0x82`), and byte 3 is zero. Verified
across 72 single-instruction builds covering every combination of `fabs`,
negate and saturate on both operands. Bytes 0 and 2 are fields and vary; byte 2
is the per-operand modifier mask.

This replaced a recorded "opcode-dependent length", which would have been an
odd thing for an ISA to do and was the wrong reading. Decoding was verified at
**192/192** modifier builds consuming exactly to the store across both widths,
and **84/84** end-to-end with 114/114 chained destinations.

Still open, but no longer blocking: whether multiply's two extra bytes are
padding or a field that is always zero. The four-byte block is identical in all
three forms, which favours padding.

**Class `0xf` (floor / ceil / trunc / rint / exp2 / log2 / rsqrt) has its own
layout.** It does *not* follow `byte[0] = (dest << 3) | class`:

    byte[3]   destination field, raw, same convention as a load
    byte[5]   the single source field, DOUBLED
    byte[8]   rounding mode: 00 rint, 02 floor, 04 ceil, 06 trunc
    byte[0] bit 7 + byte[1]   operation family

Destination confirmed 6/6 against the store's source field or a consumer's
operand, over `00`, `04`, `08` and `0a`. Source confirmed 6/6 against the
producing instruction's destination -- `byte[5]` read `00`, `08`, `0c` and `14`
for source fields `00`, `04`, `06` and `0a`. Why the source is scaled here and
nowhere else is not established.

Assuming the arithmetic layout for this class would report register 4 for float
`floor(a)`, which stores from register 0 -- the same hazard shape as reading a
float rule at half precision.

`1.0f/a` has different `byte[6..7]` (`10 48` against `b0 40`), so it is a
distinct sub-form and is not named.

Whole-stream decoding, both widths, including class-`0xf` builds: **142/142**
end to end, **142/142** final destinations against the store, **242/242**
chained destinations read by a later instruction.

**Class 7's length is keyed by an operation family and a sub-opcode.**
`byte[0]`'s upper five bits are the family and `byte[1]`'s LOW nibble the
sub-opcode; `byte[1]`'s high nibble carries per-source flags, which is why
keying on the whole byte split forms that share a length. Keyed
`(byte[0] & 0xf8, byte[1] & 0x0f)` this is conflict-free across all 788 class-7
instructions in the corpus, and it replaces three earlier tables that keyed on
`byte[1]`, `byte[2]`, `byte[4]` and `byte[6]` in combination.

Every entry is fixed by a **single-instruction body** -- the strongest evidence
available here, since the length is then the byte count between the loads and
the store, with no length table consulted:

    uint a*b, mulhi(a,b)                    12 bytes   (0x98, 0x0)
    uint a+b, a*3, a<<1, addsat             10 bytes   (0x98, 0x1)
    int -a, subsat                          10 bytes   (0x18, 0x1)
    uint a>>1, a>>2, a/2, extract_bits      12 bytes   (0xa0, 0x0)
    reverse_bits                             8 bytes   (0xa0, 0x4)
    clz                                      8 bytes   (0xa0, 0x5)
    as_type<uint>(float(a))                  8 bytes   (0xa0, 0x7)
    popcount                                 8 bytes   (0x20, 0x5)

Metal's integer builtins are what made this reachable: `mulhi`, `popcount`,
`reverse_bits`, `extract_bits`, `addsat`, `subsat` and constant divisors each
compile to one instruction, isolating a form that otherwise appears only inside
a long software sequence.

**A 4-byte form exists in classes 1, 2 and 3.** `byte[2]` in `{0x3a, 0x3b,
0x3c, 0x23}` for class 3, and `0x21`/`0x31` in the arithmetic table. It is
recognised from `byte[2]` before the key is built, because at 4 bytes `byte[4]`
already belongs to the next instruction. The earlier 14-byte reading was one of
these swallowing a following 10-byte class-7 add:
`8b 13 3a 11 | 9f 11 54 0a 03 14 38 ac 13 05`. An operation count settles it
independently: `(((a&b)&(c&d)) & ((e&f)&(g&h)))` needs seven ANDs for eight
inputs, and the 4-byte reading gives exactly seven instructions where the
14-byte reading gives six.

The 4-byte form with opcode 2 **accumulates into its destination**. In
`(a*b) + sqrt(c+d)` the closing `09 09 1a 05` writes register 0, where the
product already is; without the implicit read the product is destroyed and its
producer looks unread.

**Class 2 carries more operand slots than the 6- and 8-byte forms show.**

    byte[5]   source, at length >= 10 as well as at 8, except on byte[2]
              0x07 and 0x1f (the address selects, which read pre-offset
              buffer pointers): 10/10 valid elsewhere, 4/32 on those two
    byte[9]   source on byte[2] 0x09, 0x0f, 0x1b, 0x1d, 0x24, 0x25, 0x27,
              0x2f, 0x35, 0x3d -- 100% valid there, against 22% on 0x07,
              0% on 0x1f, 0x19, 0x29 and 0x2d, and 60% on 0x21
    byte[4]   bit 1 and bit 0 are length extensions, so a key masking
              byte[4] & 0xa0 conflates forms of different length

**`byte[2] = 0x10` with `byte[4]`'s bit-1 extension carries a third source in
`byte[7]`.** `half (a*b) + sign(c+d)` closes with
`80 05 10 03 1e 02 81 04 00 20`, and `byte[7]` is the register the preceding
min wrote. `float sign(a)` isolates the same shape at `byte[2] = 0x09` without
the extension and needs no third source, which is what keeps the rule scoped:
applied to every extended arithmetic form it wins the same stream and costs
nine valid operands.

**Integer division and modulo lower to float reciprocal plus Newton-Raphson,
not to a magic multiply.** A `u2f` conversion, a reciprocal, three to five f32
`fadd`/`fma` steps, an `f2u` back, then an integer multiply-high and a
compare-and-correct tail in class 2. The signed form wraps that in an
`abs`/sign fixup; `%` appends multiply-then-subtract. These are the ~350-byte
sequences that previously would not tile at all.

## Measuring coverage

`tools/derive/coverage.py` compiles a corpus of 534 shaders across `float`
(142), `half` (142), `int` (125) and `uint` (125), decodes each, and groups
what fails. The grouped failure list is the worklist; the number on its own is
not the point.

A build counts as **verified** only if it decodes end to end AND the last
instruction's destination is the register the store reads AND every
intermediate destination is read by a later instruction. Those are dataflow
facts the encoding cannot manufacture.

That strictness is not decoration. Tiling alone establishes nothing here:
`classify()` accepts 5 of the 8 possible low-three-bit values, so most bytes
look like a valid instruction start, and a tiler with free lengths fits almost
anything. Tried once without the semantic filter over 168 of these streams, it
"learned" 97 forms and reported 104 unique tilings, every one unsupported.

The same weakness shows up one level down. "Does this source name a register
something wrote?" passes for `pow`, whose final operation reads register 8
where the rule gives 4 -- and register 4 is also live. Only the whole-stream
check catches it.

Three tools feed the table, in increasing order of reach and decreasing order
of directness:

| tool | method | reaches |
|---|---|---|
| `harvest.py` singles | body between the loads and the store is ONE instruction, so its length is its byte count | forms that occur alone |
| `harvest.py` tails | decoding stalls with a remainder that is one instruction, checked against the store | forms that never occur alone |
| `infer.py` | enumerate tilings, keep only the semantically consistent ones, report a length only if it is the single survivor | forms that occur only mid-stream |

## Where it stands

Against a 534-shader corpus spanning `float`, `half`, `int` and `uint`:

| | |
|---|---|
| tiles end to end | **534/534 (100%)** |
| fully verified | **534/534 (100%)** |
| sources naming a register something wrote | **3635/3647 (99.67%)** |
| arithmetic instructions carrying a known mnemonic | **799/1748 (45.7%)** |

Verified is the one that matters -- a stream can tile and still name the wrong
registers -- and the third figure is the sharpest correctness signal available:
a real source field names a live register essentially always.

**Read the fourth row before the first.** 100% here means every stream in the
corpus divides into instructions whose boundaries, destinations and sources are
consistent with the dataflow the shader must perform. It does **not** mean the
ISA is decoded. For 949 of 1748 arithmetic instructions -- 54.3% -- the
operation itself is still unnamed, rendered as `math?b1=...,b6=...`,
`alu4?op=N` or `unary?b2=...`. What has been established is the *framing*:
where each instruction starts and ends, which register it writes, and which
registers it reads. What it computes, in most cases, has not.

That distinction is the whole reason this repository quotes measured figures
rather than a coverage percentage. A decoder that frames every instruction
correctly and names half of them is genuinely useful for dataflow work and
genuinely unfinished as a disassembler, and one number cannot say both.

### Corrections that only surfaced once something disagreed

Several rules were right on every witness until one case separated them:

- **The arithmetic base length is 6 for every opcode, fma included.** fma looked
  like a base of 8 because every fma measured carried `byte[4]` bit 0 -- `0x81`,
  `0x83`, `0x91` -- so 8 and 6+2 agreed everywhere. `39 07 2e c1 a0 08` has the
  bit clear and is six bytes.
- **Class-2 destinations must not be masked even at 16 bit.** Masking always
  made half `clamp(a,b,c)` decode as one 12-byte instruction whose destination
  happened to match the store. Read correctly it is max-then-min, the max
  writing register 3 -- odd, and invisible under the mask. This is how a wrong
  length got PINNED by the audit.
- **Class-2 sources are seven-bit fields split across two bytes.** `byte[1]` and
  `byte[3]` carry bits 1..6; bits 3 and 4 of the type byte carry the low bits.
  At 32 bit that bit is always 0, so `& 0x7e` looked correct. Settled by
  sweeping a compiler *constant*: for `(a < K)`, `byte[3]` is `0x80 | (K & 0x7e)`
  and K's bit 0 lands in the type byte's bit 4, across fifteen values of K.
- **`(byte[1], byte[6])` does not key the math class.** `1.0/a` is 10 bytes and
  the integer multiply-add is 12 with the same pair; `byte[4]` separates them.
- **The arithmetic gate is the three-bit opcode, not `byte[2]`'s low nibble.**
  Five table entries turned out to be search-derived lengths for instructions
  the ordinary rule already handled.
- **Compact float immediates are not registers.** `a * 2.0` is
  `09 c1 15 01 80 c0`, where `byte[1]` is the literal. Bit 7 alone cannot mark
  it -- that is the live-after flag -- but bits 7 and 6 together can, since a
  field with both masks to `0x40`+ and no register field exceeds `0x14`.

### Rules rejected *after* they raised the headline figure

| candidate | raised coverage | names a written register | kept? |
|---|---|---|---|
| class 7's second source in `byte[4]`, doubled | +26 builds | 100% on six forms | yes, whitelisted |
| half min/max as an adjacent register pair | +6 builds | 100% | yes |
| `byte[1]` as class 7's second source | +8 builds | 74% | no |
| an extra source at `byte[7]` | +8 builds | 83% | no |
| a load operand at `byte[8]`/`byte[9]` | 0 | — | no |
| `byte[5]` read raw rather than halved | — | worse on every group | no |
| `byte[9]` as a source on every class-2 form | +1 stream | 36 wrong operands | no, scoped to 10 `byte[2]` values |
| `byte[7]` as a source on 8-byte class 2 | +1 stream | 6/13 | no |
| `byte[7]` as a third source on every extended arithmetic form | +1 stream | 9 wrong operands | no, scoped to `byte[2]=0x10` |
| the class-2 tie-break bit taken from `t` bit 0 at 16 bit | — | worse at every bit position tried | no |
| reading the 14-byte class-2 form as 10 + 4 | — | loses a tiling | no |

Adding *any* plausible source makes an otherwise-unread destination look read,
so coverage improves whether or not the claim is true. Only the third column
separates them, and even that passed `pow`, where only the whole-stream check
caught it.

### Known gaps

- **Mnemonics, for 949 of 1748 arithmetic instructions.** The largest gap by
  far. Lengths, destinations and sources are established for these; the
  operation is not. Class 7 alone accounts for most of it, rendered as
  `math?b1=...,b6=...`. The family/sub-opcode split below narrows where the
  name must live -- `byte[0]`'s upper five bits and `byte[1]`'s low nibble --
  but naming them needs shapes that isolate one operation at a time, and the
  obvious builtins are exhausted.
- **Two rules rest on thin evidence, and are marked as such in the source.**
  `byte[5]`'s bit 7 as a live-after flag on `byte[2]=0x1f` has two witnesses,
  both uncontradicted, costing no operand validity. And `byte[4]`'s bit 7
  marking the destination as a source on the same `byte[2]` cannot be checked
  by the usual operand test at all -- adding a destination as a source can
  never produce an invalid operand, so the metric would endorse it either way.
  The argument there is that a modulo's correction step must read the
  remainder. Both are scoped as narrowly as the evidence allows.
- **`ctz`, `rotate`, `absdiff` and `int a % 4` do not decode.** New forms
  outside the corpus: class-3 `byte[2]` `0x2e` and `0x1c`, class-9 `byte[2]`
  `0xe7`, and byte `0x16`.
- **The half `fract` family puts something in `byte[3]` that is not a
  register.** It tracks allocation, coming out at four times the highest
  register in use as the expression deepens. Not decoded.
- **Class-2 `byte[5]` and `byte[9]` on the address-select forms** name
  buffer-pointer registers set up before offset 64. Nothing in the decoded
  region writes them, so they cannot be checked by the dataflow test and are
  deliberately excluded rather than counted.

Resolved since the previous revision: integer division and modulo (4 streams
that would not tile) and the 29 streams that tiled but were inconsistent. Both
are covered in the section below.

## The round trip, and what it says the decoder does not read

Every scoreboard above measures what the decoder *said*. None of them can see a
field it never read: an ignored byte costs nothing on `realcov`, nothing on
`coverage`, nothing on `simdcov`. That is a structural blind spot, and it is
why "100% framed" and "534/534 verified" coexist with an ISA that is mostly
unread.

`tools/derive/agx_encode.py` closes it. It takes the decoded *claims* -- and
only the claims -- and puts them back into bytes:

    python3 tools/derive/roundtrip.py           # binaries and corpus
    python3 tools/derive/roundtrip.py --real    # the thirteen binaries only

`record()` is the audit boundary. It reads the semantic properties -- mnemonic,
dest, srcs, immediate, branch_target, minmax_type -- and never `Insn.raw`.
`dest_field` and `insn_class` are excluded too: they are `raw[0] >> 3` and
`raw[0] & 0x0f`, raw slices wearing a field's name, and admitting either would
reconstruct `byte[0]` by construction. Mnemonics that mark themselves unknown
are refused as an encoding source even though they spell raw byte values into
their own text.

`encode()` is strict: it returns bytes only when every bit is placed by an
established rule, and otherwise raises `NotEstablished` naming the bytes it
cannot justify. The refusal *is* the finding. `encode_partial()` is the
diagnostic: it places what it can, leaves the rest zero, and reports which is
which, so a byte that comes back different can be sorted into a field the
decoder **ignores** and a field the decoder **misreads**.

Nothing here is baked in because it happened to be constant. A fixed value is
emitted only where `agx_decode` dispatches on it -- the `0x67` of a load, the
`(byte[1], byte[2])` of a control form, the `a0 10 06` preamble tail -- or
where a derivation writes the byte down, as `insn_len` does for the barrier and
the class-6 comment does for `0e 00 00 00`. `byte[6] == 0x20` in 2099
consecutive loads establishes nothing and is left unclaimed.

### Where it stands

Over the thirteen M4 Max binaries and the 534-shader corpus, 5925 instructions:

| | |
|---|---|
| re-encode byte-exactly | **624/5925 (10.5%)** |
| ...and with every bit placed by a rule | **555/5925 (9.4%)** |
| bits an established rule places | **141328/476064 (29.7%)** |

Read the third row. Framing is complete and the *encoding* is 30% modelled: of
every bit in a decoded stream, seven in ten are bits no rule in this repository
reads. The 9.4% is the end marker and the threadgroup barrier -- the two forms
whose bytes are written down in full -- and nothing else.

By kind, bits placed:

| kind | n | bits placed | |
|---|---|---|---|
| `end` | 547 | 17504/17504 | 100% |
| `ctrl` | 82 | 3612/3904 | 92.5% |
| `preamble` | 545 | 13080/17440 | 75.0% |
| `alu` | 820 | 27047/40240 | 67.2% |
| `mov` | 19 | 418/624 | 67.0% |
| `atomic` | 1 | 39/112 | 34.8% |
| `math` | 905 | 24093/75120 | 32.1% |
| `minmax` | 193 | 3834/13632 | 28.1% |
| `store` | 553 | 13825/61936 | 22.3% |
| `unary` | 144 | 1904/8560 | 22.2% |
| `load` | 2116 | 35972/236992 | 15.2% |

### Fields the decoder misreads

Twenty-one instructions where a bit the encoder *claimed* came back different.
These are contradictions rather than gaps, and they are pinned in
`tests/test_round_trip.py` so a new one cannot land quietly.

- **The f32 width tag is not always set** -- 20 instructions, `alu` `byte[0]`,
  `byte[1]` and `byte[3]`. `Insn.dest` states that "at f32 the field is the
  register with bit 0 set" and `Insn.srcs` says the same of every source, so
  both mask bit 0 away and neither can see a counterexample. `11 03 19 04` is
  class 1 -- f32 by `ARITH_WIDTH3` -- with destination field `0x02`, bit 0
  clear; `19 03 2c 12 00 02` carries source field `0x12`. Either the width rule
  or the tag rule is wrong, and the masks are why 78 builds of derivation never
  had to choose.
- **Length and `byte[4]` are not in bijection** -- 1 instruction, `alu`
  `byte[4]`. `insn_len` derives the length from `byte[4]`'s two extension bits,
  so the length ought to invert; `ARITH_FORM_LEN` overrides the length from
  `byte[2]` for eleven values, and on `80 04 09 00 1c 81 00 02` the table says
  8 while `byte[4] = 0x1c` says 6.

### Fields the decoder ignores

Grouped by how far the field is from being usable. This is the work queue.

**Derived, written down, and unreachable.** Nothing has to be measured again;
these need an accessor and a place in the record.

- `load` `byte[3]`, 1723 differ. The load's destination register -- the most
  consulted field in the whole project. `load_map()`, `resolve_sources()`,
  `realcov` and `shaderbuild.split()` all read `raw[3]` as one, and
  `Insn.dest` returns `None` for kind `load`.
- `load`/`store` `byte[4]`, 2097 differ. The argument-table slot, `4 * (used
  buffers + array ordinal)`, derived over 30 builds. Only `load_map()` reads it.
- `load`/`store` `byte[12]`, 2668 differ. The access-width field, `0x42`/`0x44`/
  `0x46`/`0x48`/`0x40` and `0x66`, `0x10`/`0x11`/`0x12` on a store. Derived
  beside `IMAGE_WRITE`; no property reports it.
- `load`/`store` `byte[9]` on threadgroup accesses, 1184 differ. The byte-offset
  immediate in the top eleven bits of the little-endian halfword.

**One bit, one question.** A single unmodelled field each; the whole rest of
the form re-encodes.

- `preamble` `byte[0]`, 545 differ -- the only difference in all 545. Those four
  bytes *are* a class-4 `get_sr`, and the preamble path reports neither its
  destination nor `byte[1]`'s selector.
- `ctrl` `byte[1]`/`byte[2]`, 20 differ. `CTRL_FORMS` maps nine `(byte[1],
  byte[2])` pairs onto five names, so `br` is both `00 54` and `01 54`, and
  `else` and `endif` each have a `byte[2]` bit 5. The name cannot say which.
- `ctrl` `byte[3]` on a mask push, 10 differ -- bit 1, "a modifier rather than
  part of the name".
- `ctrl` `byte[0]` bit 7, 5 differ. Only the loop latch presents `0x8f`.
- `mov` `byte[0]` bit 3, 10 differ. `dest` folds the destination field's low bit
  together with `byte[2]` bit 2 and the two cannot be separated again.
- `mov` `byte[2]` bit 0, 1 differs. `0x10` and `0x11` both decode as `get_sr`.

**Layouts that are worse than the framing suggests.** Several bytes differ at
once, so what is missing is a form selector rather than a field.

- `minmax`, 16 byte positions. `byte[2]` chooses the class-2 form -- min/max,
  select, compare, step, address-select -- and *no property reports it*;
  `mnemonic` and `minmax_type` both read `byte[4]` instead, which is why a
  select and a compare both come out named `fmin`. Past six bytes the position
  of every operand after the first is chosen by `byte[2]`, `byte[5]` bit 7 and
  `byte[7]` bit 1, so none of them can be placed at all.
- `unary`, 10 byte positions. `byte[2]` selects the class-3 form and is
  unreported outside `CLASS3_MOV`/`CLASS3_COPY`; the second operand is `byte[3]`
  or slot@50 depending on it.
- `math`, 11 byte positions. `byte[0]` bits 3-7 and `byte[1]` are the operation
  family, established only for the cross-lane and named-rounding forms -- the
  same 949-of-1748 mnemonic gap, now with a byte count attached. `byte[2]` is
  read only as a length key.
- `load`, 13 byte positions, of which `byte[2]`, `byte[6]`, `byte[8]` and
  `byte[11]` have never been examined at all. A 14-byte load is three bytes
  modelled, three derived-but-unreachable, and eight untouched.

`byte` positions that are zero in every witness are listed separately by
`roundtrip.py`; they re-encode by accident and are not evidence of anything.

### A convention violation the encoder had to refuse around

`Insn.srcs` ends in `if self.kind != "alu": return ()`, so `tex`, `class6`,
`imgwrite` and `cvt` all report `()` -- which in this project means
"established: there are none". For class 6 that contradicts `class6_len`'s own
comment, "No destination, no sources: neither is established". The encoder
refuses on those kinds by name rather than trusting the `()`, and
`test_encode_refuses_kinds_with_no_layout` pins the contradiction rather than
papering over it.

## Uniqueness is not correctness

Two failure modes, one level apart, and the second is the one that bites.

**Ambiguity within a known alphabet.** Two 4-byte ALU instructions span exactly
the bytes one 8-byte ALU does, so a greedy or backtracking decoder picks one
and presents it as a decode. A 39-build sweep tiled uniquely throughout, but
`((a+b)*(c+d)) * ((a-b)*(c-d))` admitted **five** valid tilings, and a reading
taken off that build was one arbitrary choice reported as fact. It was
discarded. The length rule above now makes decoding deterministic, so this is
resolved -- `tilings()` is kept only as an independent cross-check.

**An incomplete alphabet, which enumeration does not protect against at all.**
A stream containing an unidentified instruction form can still admit exactly
one tiling under the forms you *do* know, and that tiling will be wrong while
looking unique -- forcing an unknown form into a known one deforms the
surrounding tiling to fit. This is the same failure as a backtracking decoder
returning its first hit, one level up.

It has already produced a wrong answer here, and the resolution shows the guard
was pointing at the right thing. A build using `fabs` appeared to show a 4-byte
add at `byte[2] == 0x1c` against the multiply's `0x19` -- a clean two-point
result answering an open question. It was wrong. The missing form was the
10-byte arithmetic instruction: `fabs(a)+b` is a *single* instruction, not a
4-byte add followed by something else. So the 4-byte add never existed, and
both independent tells -- the prefix collision, and the length rule
disagreeing -- were pointing at the same absent form rather than at two
separate problems.

`fully_decodable()` is the guard: **a build is fit for deriving fields only if
every byte is consumed by an already-established form.** Three of 78 builds in
one sweep fail it. Excluding them is what separated 132 trustworthy
instructions from the wrong answer above.

**Prefer closing hazards over closing gaps.** A gap is a form that fails to
decode: you know you cannot read it. A hazard is a form that decodes into
something sensible-looking and wrong, and it raises nothing. Three have turned
up here -- the nested Mach-O whose metadata diffed like restructured code, the
10-byte arithmetic form that made a 4-byte add appear, and half precision's
register encoding -- and each was worth more than the gap competing with it for
attention. The alphabet also grows about as fast as it is probed (five classes
from six builtins), so the guard is load-bearing rather than a formality.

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

**Mnemonics for most of class 7, and for the 4-byte forms.** 949 of 1748
arithmetic instructions in the corpus decode with correct framing, destination
and sources but no name. This is the largest open item in the file and the one
that most limits what the derived tables are good for: they support dataflow
reasoning over a shader today, not a readable disassembly. The family and
sub-opcode fields are located (`byte[0] & 0xf8`, `byte[1] & 0x0f`); what is
missing is a shape that isolates each one, and Metal's builtins are exhausted
for the cases already named.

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

**What `byte[2] & 7` means in the 4-byte form.** This entry previously read
that every 4-byte instruction observed was a multiply with `byte[2] == 0x19`
(or `0x39` when the result feeds another ALU) and that no shape produced a
4-byte non-multiply. That is no longer true: 4-byte forms are now established
across classes 1, 2 and 3, at `byte[2]` `0x21`, `0x31`, `0x23`, `0x3a`, `0x3b`
and `0x3c`, and the opcode-2 form accumulates into its destination. What the
three-bit opcode *names* in these forms is still open -- masked it is 0, 1 or
2, and none of those matches a known opcode, so the form may not share the
6/8-byte layout after all. The decoder renders them as `alu4?op=N` and
`logic4?b2=...` rather than inventing a mnemonic.

**`byte[7]` in the 8-byte FMA**, which varies over `20`, `28` and `c0`. In the
*12-byte* form, byte[7] bit 1 is a saturating-output flag: `fabs(a)*b` has
`80`, `saturate(fabs(a)*b)` has `82`, and `clamp(x,0,1)` lowers to the same
encoding as saturate -- a second confirmation rather than a separate fact.
Whether the same bit does the same job in the FMA form is unchecked, so it is
recorded scoped to where it was measured.

**The 10-vs-12 length question is resolved** and has moved to the established
list: `byte[4]` bit 1 marks a fixed four-byte modifier block appended to the
base form, so the length is base + 4, with multiply carrying two further bytes.

**Half cannot settle it.** Half never emits the 12-byte form at all -- `fmul`
with modifiers is 10 bytes there where float is 12 -- so that avenue is closed
rather than negative. The test remains a build where those trailing bytes are
non-zero.

**The class-9 immediate form.** `a*2.0f` is `09 c1 15 01 80 c0` -- six bytes,
where `byte[4] == 0x80` would otherwise predict eight. One observation, so the
form is recorded and declined rather than decoded. It does retroactively
explain the `a+a` strength-reduction noted several rounds ago as "unusable".

**The unary class's modifier encoding.** `-fabs(a)` has byte[2] `0f` where
`fabs(a)` has `0e`, and gains byte[5] bit 3 -- so byte[2] bit 0 looks like an
absolute-value flag, except plain `fabs(a)` does not set it. Both `fabs(a)` and
`-a` carry byte[5] bit 1, so that is not abs either.

One reading fits all three: abs and negate live in different bytes, and byte[5]
bit 1 means something else that both happen to carry. It is consistent with
every observation and **unfalsified rather than confirmed**, because settling it
needs a class-b instruction carrying neither modifier and no operation has been
found that lowers to one. Recorded here as an open hypothesis, not as a field.

**Class 0xf's operation selector.** floor/ceil/trunc/rint appear to be chosen
by the last byte (`02`/`04`/`06`/`00`), but that comes from a survey rather than
a verified decode. A lead, not a field.
