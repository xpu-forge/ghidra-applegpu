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

## Measuring coverage

`tools/derive/coverage.py` compiles a corpus of 168 shaders across `float`,
`half`, `int` and `uint`, decodes each, and groups what fails. The grouped
failure list is the worklist; the number on its own is not the point.

A build counts as **verified** only if it decodes end to end AND the last
instruction's destination is the register the store reads AND every
intermediate destination is read by a later instruction. Those are dataflow
facts the encoding cannot manufacture.

That strictness is not decoration. Tiling alone establishes nothing here:
`classify()` accepts 5 of the 8 possible low-three-bit values, so most bytes
look like a valid instruction start, and a tiler with free lengths fits almost
anything. Tried once without the semantic filter over these 168 streams, it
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
| tiles end to end | **99.3%** |
| fully verified | **94.6%** |
| sources naming a register something wrote | **99.5%** |

Verified is the one that matters -- a stream can tile and still name the wrong
registers -- and the third figure is the sharpest correctness signal available:
a real source field names a live register essentially always.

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

Adding *any* plausible source makes an otherwise-unread destination look read,
so coverage improves whether or not the claim is true. Only the third column
separates them, and even that passed `pow`, where only the whole-stream check
caught it.

### Known gaps

- **Integer division and modulo, 4 streams.** The only shaders that do not
  tile. Software sequences ~350 bytes long containing several one-off forms
  each; no shape isolates one.
- **`pow`'s family** reads register 8 where halving `byte[5]` gives 4, and 4 is
  also live. Reported as a gap rather than decoded wrongly.
- **29 streams tile but are inconsistent**, almost all integer chains whose
  result reaches a later instruction through a field not yet identified. Length
  sweeps and per-group scaling alternatives have both been tried and are worse.
- **The half `fract` family puts something in `byte[3]` that is not a
  register.** It tracks allocation, coming out at four times the highest
  register in use as the expression deepens. Not decoded.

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

**Whether `byte[2] & 7` means anything in the 4-byte form.** Every 4-byte
instruction observed is a multiply with `byte[2] == 0x19`, or `0x39` when the
result feeds another ALU -- bit 5 carries the same meaning here as in the
longer forms, so matching `0x19` exactly missed every chained occurrence and
reported "form not established" on a form that was. Masked, it is 1, which
is not one of the three known opcodes -- so the form may well not share the
6/8-byte layout. Resolving it needs a 4-byte non-multiply, and no shape
producing one has been found: `(a+b)+(c+d)` reassociates into a three-
instruction chain with no 4-byte form at all, and the `fabs` shapes that
appeared to produce one are exactly the untrustworthy builds above. The
decoder renders these as `alu4?op=N` rather than inventing a mnemonic.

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
