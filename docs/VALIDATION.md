<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Validation status

This document records what has and has not been measured about this module's
decoding, how it was measured, and how to reproduce it. It exists because the
figures this repository used to quote — "~100 opcodes", "96% average decode
coverage", "100% G16 base-mnemonic decode" — were each true of something, but
none of them was a statement about whether the module decodes Apple GPU code
*correctly*.

## 1. There is no vendor oracle for this ISA

Apple publishes no GPU disassembler, no ISA reference, and no encoding tables.
Nothing in this repository can be checked against the vendor. Everything below
is measured against community reverse engineering, and is qualified accordingly.

Two independent community models exist:

- **[dougallj/applegpu](https://github.com/dougallj/applegpu)** — a Python
  disassembler and emulator for the Apple G13 (A14 / M1) GPU, built from
  extensive hardware-level reverse engineering. BSD-3-Clause.
- **Mesa's Asahi AGX model** — `src/asahi/isa/AGX2.xml` plus the generator and
  reference disassembler around it, used by the Asahi Linux Mesa driver to
  print what its compiler emitted. MIT, Valve Corporation.

### How far these can be trusted

They agree with each other. Run dougallj's decoder over the 555 encodings in
Mesa's own test corpus (`src/asahi/isa/test/cases.txt` in a Mesa checkout;
not part of this repository, see `DEVELOPMENT.md` on `MESA_DIR`):

| check | result |
|---|---|
| instruction **length** agreement | **555 / 555 (100%)** |
| encodings dougallj fails to match at all | 0 |
| encodings dougallj raises on | 6 (all `smpf`) |
| mnemonic agreement | 210 / 555 identical spelling |

The 345 mnemonic differences are a one-to-one **naming** map between the two
projects, not disagreements about what the bits mean:

```
Mesa            dougallj                Mesa            dougallj
load        <-> device_load             ldimm       <-> mov_imm
store       <-> device_store            hfma        <-> fmadd16
csel        <-> fcmpsel / icmpsel       hmul        <-> fmul16
jmp_none    <-> jmp_exec_none           smpf        <-> texture_sample
latomic     <-> threadgroup_atomic      lload       <-> threadgroup_load
```

Two independent reverse-engineering efforts landing on identical instruction
lengths for 555 encodings, with a clean bijection on names, is strong evidence
that both describe the same instruction set correctly. That is the basis on
which they are used as an oracle here. It is not vendor confirmation, and it
does not become one by being repeated.

### What the oracle is an oracle *for*

**It is a G13/G14-era oracle, not a G15/G16 one.** This matters, because this
repository previously asserted the opposite.

Mesa's file is named `AGX2.xml`, and this repository read "AGX2" as "the
G15/G16-era encoding used by Apple M3/M4". That reading is not supported. The
evidence against it is the table above: dougallj's decoder covers **only** the
G13 (A14/M1) generation, and it decodes Mesa's entire "AGX2" corpus with 100%
length agreement. "AGX2" is Mesa's second-generation *model of the ISA*, not
GPU generation two.

## 2. Real M4-class code decodes under neither reference

`test/kernels/` contains thirteen genuine Apple GPU dylibs — Mach-O
`cputype 0x1000013`, symbols `_agc.main` and `_agc.main.constant_program`,
FlatBuffers metadata naming the kernel and the `compute` stage. They are real
Apple compiler output, and the shader body starts at offset 0x40 of
`__TEXT,__text` (the symbol table says so; below it sits the separate
`constant_program` and alignment padding).

Walking those shader bodies with each reference decoder, trying every even
start offset from 0 to 0x60 and keeping the best:

| decoder | best byte coverage of a real M4 shader body |
|---|---|
| Mesa AGX2 reference | 11% – 38% (median ~19%) |
| dougallj/applegpu | no coherent decode |

For calibration, the same walker applied to a stream built by concatenating
120 encodings from Mesa's own corpus recovers **100%** of it. The walker is not
the problem.

**Conclusion: the G15/G16-era Apple GPU encoding is not publicly modelled, and
this repository cannot make an accuracy claim about it.** Not a low one, not a
high one — there is nothing to measure against.

## 3. What was measured, and the numbers

### 3.1 G13 grammar, operand level, against the community reference

Oracle: dougallj/applegpu's rendered disassembly of the 555 encodings in the
Mesa corpus. Method: `scripts/CorpusDumpFull.java` lays each encoding at a
spaced address padded with Mesa's `CA FE BA BE` filler, disassembles the leading
instruction, and reports the rendered text **and the byte length consumed**;
`scripts/validation/compare_g13.py` scores it.

Three tiers are reported, weakest normalisation first:

- **length** — did the grammar consume the same number of bytes? No naming or
  rendering involved. A wrong length is the worst defect class: in a real
  stream, everything after it decodes from the wrong offset.
- **mnemonic** — agreement after an explicit spelling-alias table (this repo
  calls `imadd` `imad`, `mov_imm` `mov`, and so on). Spelling only; no two
  different instructions are ever mapped onto each other.
- **exact** — the whole rendered line agrees after normalising four pure
  rendering conventions: whitespace, the `#` immediate sigil, hex-vs-decimal
  immediates, and the two spellings of a negative hex literal (`0x-27A` from
  the reference, `-0x27a` here). Operand order, register names, modifier
  suffixes and condition codes are **not** normalised.

Six of the 555 encodings are excluded from the rates below: the reference
decoder itself raises on them (all `smpf`), so there is nothing to compare
against. The denominator is therefore 549.

| | before | after |
|---|---|---|
| **exact operand-level match** | **2.2%** (12/549) | **18.8%** (103/549) |
| length agreement | 85% (467/549) | 91% (499/549) |
| wrong operands | 334 | 294 |
| wrong mnemonic | 115 | 96 |
| wrong length | 79 | 39 |
| undecoded (UNKNOWN) | 9 | 17 |

The undecoded count rising is intentional: 8 memory, 5 texture, 4 control. A
grammar that says UNKNOWN is telling the reader it does not know. A grammar that
absorbs those bytes into an invented constructor is not. Withdrawing the
fabricated constructors, and refusing to guess at the encodings whose length the
reference reads differently, moves cases from the second category to the first.

By family, after:

| family | n | exact | length ok |
|---|---|---|---|
| control | 44 | 36% | 90% |
| integer / bitwise | 86 | 31% | 100% |
| float | 73 | 31% | 100% |
| move / special | 75 | 22% | 100% |
| other | 83 | 22% | 90% |
| memory | 120 | 0% | 80% |
| texture / varying | 68 | 0% | 69% |

**18.8% is the honest headline for G13.** It is not a good number. It is,
however, a measured one, and it is eight times the 2.2% the module actually
achieved before this work — which nobody had ever measured, because the module
had never been compared against anything at operand level.

### 3.2 G15 (AGX2) grammar

The AGX2 grammar is *generated* from Mesa's `AGX2.xml` and then compared
against Mesa's own test corpus. That is a transcription check, not an
independent validation: it asks whether the SLEIGH translation decodes the way
the model it was generated from decodes. It says nothing about the silicon.

| | before | after |
|---|---|---|
| base mnemonic | 555/555 (100%) | 555/555 (100%) |
| length | 555/555 (100%) | 555/555 (100%) |
| **full rendered text** | **13/555 (2%)** | **13/555 (2%)** |
| `sleigh -l` conflicts | 10, no output produced | 0, builds clean |

The 2% is not a regression and not a bug: **the generated AGX2 grammar renders
no operands at all.** Every constructor is `:mnemonic is <bits> { agx2_op(); }`
— a mnemonic and a single opaque p-code op. The thirteen "exact" matches are
the two-byte instructions that have no operands (`stop`, `trap`, ...). The
previously advertised "100% G16 decode" was a base-mnemonic figure for a
mnemonic-only grammar, measured against the model it was generated from, for a
GPU generation that model does not describe.

### 3.3 The real-silicon corpus

Linear sweep of the thirteen M4-class shader bodies from `_agc.main` (offset
0x40), G13 grammar:

| | before | after |
|---|---|---|
| "decoded" instructions | 899 | 493 |
| UNKNOWN | 30 | 769 |
| **UNKNOWN rate** | **3.2%** | **60.9%** |

The 3.2% was manufactured. The most frequent "instructions" in the before run
were `g16_unk54` (102), `kernel_preamble` (46), `g16_unk27` (41), `g16_unk0F`
(40), `g16_unk46` (24), `g16_unk44` (22), `g16_compute_hdr` (20) — placeholder
constructors with invented names, guessed lengths and empty semantic bodies,
added by cataloguing the bytes that used to come back UNKNOWN. Roughly a third
of every "decoded instruction" in that run was one of them.

With those withdrawn, the true picture appears: **about 39% of a real M4 shader
body matches a G13-era encoding this grammar models, and about 61% does not
decode at all.** The 39% should be read with care — after the first undecodable
instruction the sweep re-syncs on two-byte boundaries, so instructions past that
point may be decoded from the wrong offset. §3.3.1 measures how often that is
what happened.

Two notes on the "60.9%". It is a rate over sweep *steps*, not over bytes: an
UNKNOWN consumes two bytes and a decoded instruction up to sixteen, so the
byte-level figure is 37.4% (1538 of 4110). `sweep_shaders.sh` used to print it
as `unknown_rate` beside a byte count, which read as a byte rate; it is now
`unknown_item_rate`. And the four advertised variants are two grammars: the G13
and G14 sweeps are byte-identical, and G15 carries the AGX2 grammar
alone -- G16 was generated from it too when these figures were taken, and is
now generated from the derivation instead, which §3.3.2 measures separately.

### 3.3.1 What kind of wrong

"UNKNOWN" and "decoded" is too coarse to act on, because a decode at the wrong
offset is worse than an UNKNOWN — it looks like an answer. Every step of the
sweep is therefore classified against the derived decoder (§3.4), whose framing
of these thirteen binaries is corroborated by seventeen of seventeen compiler
branch displacements landing on the boundaries it computes.
`tools/derive/grammar_agreement.py` produces this:

| of 4110 bytes, 501 real instructions | G13/G14 | G15 |
|---|---|---|
| sweep steps | 1262 | 1406 |
| exact — right offset, right length | 19 | 20 |
| mis-sized — right offset, wrong length | 70 | 63 |
| **mis-aligned — starts mid-instruction** | **404** | **265** |
| UNKNOWN | 757 | 1038 |
| no-decode (sleigh returned nothing) | 12 | 20 |
| emitted instructions | 493 | 348 |
| … on a real boundary | 89 (18.1%) | 83 (23.9%) |
| … also the right length | 19 (3.9%) | 20 (5.7%) |

So of everything these two grammars assert on real M4 code, **82% (G13) and
76% (G15) is a rendered instruction beginning inside some other
instruction.** That, not the UNKNOWN rate, is the dominant failure. Only 126 of
4110 bytes (3.1%) lie inside an instruction the G13 grammar gets entirely
right.

Seen from the reference side — what happens to each of the 501 real
instructions — the same measurement reads:

| | G13/G14 | G15 |
|---|---|---|
| recovered (offset and length) | 19 (3.8%) | 20 (4.0%) |
| visited, wrong length | 70 (14.0%) | 63 (12.6%) |
| visited, not decoded | 221 (44.1%) | 264 (52.7%) |
| never visited — the sweep was desynchronised past it | 191 (38.1%) | 154 (30.7%) |

No `math`, `ctrl`, `load`, `store`, `unary` or `preamble` instruction is
recovered by either grammar. Every one of the 39 exact decodes is an `alu` or
`minmax` form.

**The cascade.** A step that consumes the wrong number of bytes at a real
boundary desynchronises the sweep until it happens to land back on one. The
damage is therefore not a count of independent errors, and the two possibilities
imply different fixes:

| | G13/G14 | G15 |
|---|---|---|
| desync episodes | 290 | 325 |
| off-boundary steps they cover | 952 | 1059 |
| amplification (steps per episode) | 3.3 | 3.3 |
| episode length, steps: median / p90 / max | 2 / 6 / 73 | 3 / 6 / 58 |
| episode length, bytes: median / p90 / max | 8 / 22 / 256 | 8 / 18 / 196 |
| started by an UNKNOWN at a real boundary | 209 (72%) | 256 (79%) |
| started by an emitted decode of the wrong length | 69 (24%) | 62 (19%) |

A typical desync runs about 8 bytes and is over within two or three steps,
because the sweep re-tries every two bytes and real instruction lengths here
are all even. So the errors are **not** a handful of length bugs whose damage
propagates far: there are ~290 near-independent desync events, each doing local
damage. Nothing is fixed by chasing the longest cascade.

The causes, however, are concentrated. All 290 episodes trace to **14 distinct
(kind, opcode) signatures**, of which the top five cover 70%; and the 69
episodes started by an emitted decode of the wrong length come from just **nine**
(kind, opcode, length) signatures, dominated by the ten-byte `minmax` form (36)
and the eight-byte `alu` opcode 6 (10). The other 209 episodes are pure coverage
gaps: the catch-all constructor firing at a real boundary and stepping 2 bytes
where the instruction is 4, 10 or 14.

Two things follow for a fix. Getting *lengths* right — even with no mnemonic or
operand change — removes all 404 mis-aligned decodes and all 191 skipped
instructions, because every one of them is inside an episode. And the work is
bounded by instruction family, not by error count: about fourteen families, not
four hundred corrections.

### 3.3.2 G16 (derived) grammar, and why its 100% proves less than it looks

The same sweep, same thirteen binaries, `applegpu_g16.slaspec`, which includes
the grammar generated from `tools/derive/agx_decode.py`:

| of 4110 bytes, 501 real instructions | G13/G14 | G15 | **G16 (derived)** |
|---|---|---|---|
| sweep steps | 1262 | 1406 | **501** |
| exact — right offset, right length | 19 | 20 | **501** |
| mis-sized | 70 | 63 | **0** |
| mis-aligned — starts mid-instruction | 404 | 265 | **0** |
| UNKNOWN | 757 | 1038 | **0** |
| no-decode | 12 | 20 | **0** |
| UNKNOWN + no-decode, of stream items | 60.9% | 75.2% | **0.0%** |
| bytes inside an exactly-correct instruction | 126 (3.1%) | 120 (2.9%) | **4110 (100%)** |

**Read that 100% with the circularity in front of it.** The G16 grammar is
generated from `agx_decode.py`, and `grammar_agreement.py` scores every sweep
against that same decoder. The two cannot disagree about where instructions
begin, because one is a transcription of the other. This measures whether the
generator loses anything on the way from Python into SLEIGH — which is a real
question, and one that has failed before: the grammar carried its own operation
names for a while and drifted from the decoder's, so Ghidra printed `minmax`
for bytes the decoder had renamed. `tools/derive/grammar_names.py` and
`tests/test_grammar_names.py` now gate exactly that, and the shipped grammar
answers the decoder's name for 474 of 490 real instructions, generalises on 16,
and contradicts on none.

What the 100% is *not* is independent evidence that the decoder frames these
binaries correctly. That claim rests on §3.4 instead: the noise floor, the
dataflow consistency check, and seventeen of seventeen compiler-written branch
displacements landing on boundaries the decoder computed without reference to
them. Comparing G16 against the other two columns is fair — they are different
grammars measured the same way — but the right comparison for the derivation
itself is §3.4, not this table.

The G15 column is the mirror image and is worth stating beside it: 100% of
Mesa's own corpus (§3.2) and 0.0% exactly-correct bytes here. Both grammars
score 100% against the model they were generated from. Only one of those models
was built from this silicon.

### 3.4 The derivation harness (`tools/derive/`)

This is a **different artifact measured a different way**, and its figures do
not transfer to the SLEIGH grammar in §3.1–3.3.

The harness derives encodings by minimal-pair differential compilation:
compile two shaders differing in one semantic element, diff the native
instruction stream, and attribute the difference.

Because there is no oracle, "correct" cannot be measured directly. What is
measured instead is **internal consistency against the compiler's own output**:

| | |
|---|---|
| corpus | 534 shaders — `float` 142, `half` 142, `int` 125, `uint` 125 |
| self-compiled corpus, tiles end to end | 534/534 (100%) |
| self-compiled corpus, fully verified | 534/534 (100%) |
| **13 real M4 binaries, framed end to end** | **13/13, 4110/4110 bytes (100%)** |
| **of those, also dataflow-consistent** | **11/13** |
| sources naming a register something wrote (real binaries) | 453/495 (91.5%) |
| cross-lane holdout, 340 shaders | 312/340 consistent, 97.7% operands |
| arithmetic instructions with a known mnemonic | 817/1748 (46.7%) |

**Verified** means: the stream divides into instructions with nothing left
over, *and* something wrote the register the store reads, *and* every
intermediate destination is read by a later instruction or deliberately
overwritten. Those are dataflow facts the encoding cannot manufacture — a
compiler does not emit an instruction whose result nothing consumes.

Three limits on how far that 100% should be read:

0. **Framing is not correctness, and 11/13 is the counterweight to 13/13.**
   Every real binary now divides exactly into instructions. Only eleven of the
   thirteen also pass the check that every value produced is consumed. The
   residue is partly a limit of the check itself — it requires a value be read
   by a *later* instruction, which a loop back edge violates by construction —
   and partly operand layouts that are genuinely not established. Both are
   real; neither is hidden in the headline.

   The framing rests on evidence independent of the decoder: 17 of 17 branch
   displacements written by the vendor's compiler land exactly on boundaries
   the decoder derived, against a boundary density of 0.125 per byte.

1. **It is framing, not naming.** 949 of 1748 arithmetic instructions decode
   with correct boundaries, destination and sources but no mnemonic. The
   tables support dataflow reasoning over a shader; they are not a
   disassembly.
2. **Tiling alone establishes nothing**, which is why it is reported
   separately. `classify()` accepts 5 of 8 low-three-bit values, so most bytes
   look like a valid instruction start. Run once without the semantic filter
   over 168 streams, the tiler "learned" 97 forms and reported 104 unique
   tilings, every one unsupported.
3. **The operand check is necessary, not sufficient.** "Does this field name a
   register something wrote?" passes for `pow`, whose final operation reads
   register 8 where the rule gave 4 — and register 4 was also live. Only the
   whole-stream check caught it. Adding *any* plausible source makes an
   otherwise-unread destination look read, so coverage improves whether or not
   the claim is true; `tools/derive/README.md` lists the rules that were
   rejected after they raised the headline figure.

Two entries in the current tables rest on thin evidence and are marked as such
in the source: `byte[5]`'s bit 7 as a live-after flag on `byte[2]=0x1f` (two
witnesses), and `byte[4]`'s bit 7 marking the destination as a source on the
same `byte[2]`, which the operand test cannot discriminate at all because
adding a destination as a source can never produce an invalid operand.

**How much of an instruction is actually understood.** Framing and operand
validity both ask whether the decoder reached the right answer. Neither asks
how much of the instruction it had to understand to get there, and an encoder
does: `tools/derive/agx_encode.py` takes a decoded instruction back to bytes
and refuses on any form whose layout is not established.

    bits placed by an established rule   148827/470736  (31.6%)

Framing is complete; the encoding is about a third modelled. Every instruction
that decodes but will not re-encode names a field the decoder is ignoring or
misreading, which is a work queue nothing else generates -- it is how the
operand-width tag, an unmasked register field and several wrong flags were
found.

**The control that makes the framing figure mean anything.** A decoder that
frames every byte of real code has proved nothing until you know what it does
to bytes that are not shaders -- `classify()` accepts 5 of 8 low-three-bit
values, so a permissive length model tiles almost any input.

    real M4 shader code   13/13 framed end to end    4110/4110 bytes (100.0%)
    random bytes          0/200 framed                 174/64308 (0.3%)

A 99.7-point separation. This is not a hypothetical test: both community models
of this ISA were measured the same way on M4-class code and neither beat its own
noise floor -- one consumed 58.3% of real M4 bytes against 63.9% of random
bytes, worse on real code than on noise, and the other scored 50.5% against
50.1%, while both reach 100% on the G13-era generation they actually model.
Any figure quoted here has to survive the same check;
`tools/derive/noisefloor.py` runs it and `tests/test_noisefloor.py` pins it.

Reproduce with:

```bash
python3 tools/derive/coverage.py --verbose   # the table above
python3 tools/derive/audit.py                # table entries vs direct evidence
pytest tests/test_end_to_end.py -v           # pins 534/534; needs the toolchain
```

The first two need macOS with the Metal toolchain and a real GPU
(`MTLBinaryArchive` will not serialise without one). On other platforms the
end-to-end tests skip rather than fail.

### 3.3.3 The loader path, which none of the figures above exercise

Every number in 3.3 comes from `scripts/validation/sweep_shaders.sh`, which
sweeps shader bodies that `tools/derive/agx_extract.py` extracted beforehand.
None of it goes through `AppleGpuLoader`, so the grammar can be perfect and a
user who opens an archive in Ghidra can still see nothing. For a while that is
exactly what happened.

A Metal Binary Archive nests. The fat archive holds an APPLEGPU slice; that
slice is a Mach-O; **its `__TEXT,__compute` section is itself another Mach-O**,
and the native instructions are `__TEXT,__text` inside that inner object. The
loader mapped the outer section, so Ghidra was handed the inner object's Mach-O
header, disassembled the magic number as one `UNKNOWN` and stopped:

| importing a real archive | before | after |
|---|---|---|
| instructions disassembled | **1** | **7** |
| first instruction | `UNKNOWN 0xfacf` | `get_sr 0x3,thread_position_in_grid.x` |
| bytes mapped as code | 1696 (the container) | 136 (the shader) |

The seven are the whole of `out[idx] = a[idx]*b[idx] + c[idx]`: the thread
index, three loads, an `fma`, a `store`, an `end`. Their boundaries agree
exactly with the derived decoder's on the same bytes.

Two details that cost time and are worth writing down. Section NAME is not a
safe selector at the nested level -- several metadata sections there are also
called `__compute` -- so the match is segment `__TEXT`, section `__text`, with
`S_ATTR_PURE_INSTRUCTIONS`. And the segment name must be read from the SECTION
header at +16, not from the segment command: this nested object has a single
`LC_SEGMENT_64` whose command segname is the empty string, so reading it there
yields `""` for every section and the `__TEXT` test never matches.
`tools/derive/agx_extract.py` documents both; the loader repeated both mistakes
because nothing compared them.

The first 64 bytes of a nested `__text` are prologue -- `realcov.ENTRY` -- so
the entry point is created after them. Pointing it at the block start made
Ghidra render the prologue as seven junk instructions ahead of the real code.

**A multi-pipeline archive was a second gap.** A real application's archive
holds many shaders, concatenated as separate nested Mach-O objects inside the
same outer `__TEXT,__compute` — and they are PADDED apart: in a three-kernel
archive the segments of one object end 0x658 in while the next header begins at
0x6a0. Stepping by the extent the load commands describe lands in the padding,
finds no magic and reports one shader. The loader now scans for each header and
maps one block per shader, filtered by requiring a pure-instruction
`__TEXT,__text` inside each candidate so a stray magic number cannot pass. A
three-kernel archive gives three blocks, three entry points and 18 instructions.

`tools/derive/agx_extract.py` still returns only the first shader, which is
sufficient for a harness whose probes are single-kernel by construction; the
difference is documented there.

Swept across eleven archive shapes — sizes from 6 to 18 instructions, float,
half and integer, control flow, threadgroup memory, atomics, cross-lane, and a
three-kernel library. Every one descends, and Ghidra's instruction count equals
the derived decoder's on the same bytes.

**Render pipelines load, and the grammar does not model them.** These are two
separate results and only the first is good.
`scripts/generate_binary_archive.swift` now builds render pipelines as well as
compute, which it never did before, so `__TEXT,__vertex` and
`__TEXT,__fragment` exist in an archive here for the first time. The loader
handles them correctly: both are containers, both are descended into, both get
their own block and entry point.

The decoder then stalls on both — vertex at byte 110 on an unrecognised
`0x3c`, fragment at byte 64 on a math form whose length is not established. The
derivation corpus is entirely `kernel void` compute shaders, so a render shader
reaches encodings it has never seen. It **refuses** rather than mis-framing,
which is the designed behaviour, and Ghidra renders the refusal as `UNKNOWN`.

So: a render archive opens, maps and names its stages, and its instructions do
not decode. `tests/test_loader_end_to_end.py` asserts both halves, including
that `UNKNOWN` is still present, so a change that starts silently decoding
render code has to arrive with the evidence rather than as a quiet improvement.
Closing this needs a derivation pass over vertex and fragment shaders, which is
new work rather than a fix.

`tests/test_loader_end_to_end.py` builds an archive with the Metal toolchain,
imports it through the actual loader and requires the instructions back. It
skips without both the toolchain and a Ghidra with the extension installed,
which is a lot of preconditions and is why the bug survived; run with them set,
it fails on the pre-fix loader on three of its four assertions.

### 3.4.1 The harder negative control: another generation's real code

Random bytes are the easy control. The hard one is real AGX-family code from a
generation this decoder does not model, which looks plausible because it is.
Mesa's 555-case AGX2 corpus is that, and the two encodings do not overlap:

| | Mesa AGX2 | real M4 |
|---|---|---|
| whole encodings in common | **0 of 555 × 501** | |
| class-3 forms (byte[0] & 7 == 3) | 0 | 31 |
| class-5 forms | 123 | 0 |
| class-7 forms | 24 | 261 |
| 14-byte instructions | 0 | 62 |

Run through the same stream-level test as the headline figure:

| | framed end to end | bytes consumed |
|---|---|---|
| real M4 shader code | 13/13 (100%) | 4110/4110 (100%) |
| **foreign AGX code (Mesa)** | **9/200 (4.5%)** | **5444/65378 (8.3%)** |
| random bytes | 0/200 (0%) | 174/64308 (0.3%) |

Foreign code is consumed an order of magnitude more readily than noise — 8.3%
against 0.3% — which is the point of having it. A change that began accepting
another generation's encodings would move this number long before it moved the
random-byte floor. It is not zero, and the nine bodies that do frame are a
measured limit on how far the framing claim reaches.

**A gate, not a target.** Tuning the decoder until it rejects this corpus would
be fitting to Mesa. `tests/test_noisefloor.py` pins the ceiling and also asserts that
this control stays *harder* than the random one, since otherwise it adds
nothing.

One caveat the same measurement exposes. This discrimination is **stream
level**, not instruction level. Asked to decode isolated short buffers with no
framing requirement, the decoder consumes 73% of Mesa's bytes and 54% of
length-matched random bytes — a single six-byte buffer carries too little
context to reject. The strength of the headline figure comes from requiring the
whole stream to divide exactly and end on an end marker. Anyone decoding
fragments rather than whole shader bodies should read the 0.3% with that in
mind.

### 3.5 The round trip, which measures what the decoder does *not* read

Every figure above scores what the decoder said. None of them can see a field
it never read: an ignored byte costs nothing on coverage, nothing on the
operand check, nothing on the noise floor. `tools/derive/agx_encode.py` closes
that blind spot by re-encoding the decoded *claims* -- and only the claims,
never `Insn.raw` -- and demanding the original bytes back. A decoder can ignore
a field forever; an encoder cannot put one back without knowing every bit of it.

Over the thirteen M4 Max binaries and the 534-shader corpus, 5925 instructions:

| | |
|---|---|
| re-encode byte-exactly | 624/5925 (10.5%) |
| ...and with every bit placed by an established rule | 555/5925 (9.4%) |
| **bits an established rule places** | **141328/476064 (29.7%)** |

The third row is the one to read against "100% framed". Framing is complete and
the encoding is 30% modelled: seven bits in ten of a decoded stream are bits no
rule in this repository reads. The 9.4% is the end marker and the threadgroup
barrier, the two forms whose bytes are written down in full, and nothing else.

The failures are the deliverable, not the rate. `roundtrip.py` groups every
mismatch by kind and by which byte differs, and separates a byte the encoder
claimed nothing about -- a field the decoder **ignores** -- from one it claimed
and got back different, which is a field the decoder **misreads**. There are 21
of the latter today, in two populations, both pinned in
`tests/test_round_trip.py` so a new one cannot land quietly; the full work
queue is in `tools/derive/README.md`.

```bash
python3 tools/derive/roundtrip.py            # binaries and corpus
python3 tools/derive/roundtrip.py --real     # the thirteen binaries only
pytest tests/test_round_trip.py -v           # corpus part skips without Metal
```

## 4. What is deliberately left undecoded

Withdrawn rather than kept, on the principle that an unverifiable guess in a
decoder is worse than an honest gap, because the guess is invisible to whoever
reads the output:

- **45 `g16_unk*` constructors** (`data/languages/applegpu_g16.sinc`, deleted).
  Invented names, lengths inferred from how often a byte pattern appeared, and
  empty semantic bodies. Several collided with real reference encodings: the
  opc7 values 0x19, 0x39, 0x59, 0x79 and 0x1C are `threadgroup_atomic`,
  `threadgroup_store`, `threadgroup_atomic`, `threadgroup_load` and a sampling
  instruction in the reference model. They were also included by the **G13**
  slaspec, so they inflated G13's coverage too, and they made the grammar take
  roughly ten times as long to compile.
- **`mov_reg` at opcode 0xD2** (`applegpu_alu.sinc`). There is no move there.
  Bits 0..6 of 0xD2 are 0x52, the integer compare-and-push-exec family, and
  bit 7 is part of its condition code. The constructor was shadowing real
  `if_icmp` / `else_icmp` / `while_icmp` encodings.
- **All G14 extensions** (`applegpu_g14_ext.sinc`, deleted) — subgroup reduce
  and broadcast, quad reduce and permute, gather4, sample_compare_grad, extra
  barrier forms. Every one was marked UNVALIDATED in its own comment, with the
  opcode "claimed" or "chosen". None appears in either reference. The opc7=0x2D
  family covered lead byte 0xAD, which the reference decodes as
  `sampler_state_store`.
- **All G15 extensions** (`applegpu_g15_ext.sinc`, deleted) — ray query, ray
  intersect, mesh dispatch, task payload, matrix multiply, bf16 conversion.
  Same basis: self-declared UNVALIDATED opcode assignments. The file was not
  even referenced by any slaspec.

Known gaps that are *modelling debt* rather than fabrication, and are recorded
in the grammar where they occur:

- Memory operand structure. `device_load` and friends carry a format, a
  component mask, a base, an index and a signedness that the reference prints
  and this grammar does not (`device_load 0, i32, xyzw, r0_r1_r2_r3, u8_u9, 0,
  signed`). Their **lengths** are now right; their operand lists are not.
- The `lsl n` shift operand on the integer add and multiply forms.
- The condition-code operand on `fcmpsel` / `icmpsel`, and their fifth and
  sixth operands.
- The `funop` function selector (`rcp`, `rsqrt`, `log2`, `exp2` ... are
  currently mis-assigned within the 0x0A family) and the `simd_op` selector.
- `texture_sample`'s 12-byte long form; the grammar's tokens stop at 10 bytes.
- Register numbers above the 6-bit operand field. The reference merges two
  further bits from the instruction tail into each operand's register number;
  this grammar does not, so registers at or above r32 (32-bit) / r32l (16-bit)
  in those positions render as the low alias.
- The 16-bit half-register destination writes four bytes of p-code where the
  architecture writes two — SLEIGH allows one export size per table.

## 5. Reproducing this

Everything the harness needs beyond a Ghidra install is created by
`scripts/validation/testenv.sh`, which both validation scripts source: the
`AppleGPU` processor-module skeleton and its `Module.manifest` inside the
private Ghidra copy, the `__TEXT,__text` bodies extracted from
`test/kernels/*_m4max.bin`, the placeholder image `dump_corpus.sh` imports, and
a lock so two harness runs cannot overwrite each other's installed grammar
mid-sweep. None of that used to exist in the repository, so the figures in §3.3
could previously be reproduced only by someone who had assembled it by hand.

`REPO` defaults to the checkout the script lives in, so the commands below work
from any directory.

```bash
# 1. A private Ghidra to install the built grammar into. It MUST NOT be the
#    install in GHIDRA_INSTALL_DIR: the harness overwrites the module's
#    data/languages on every run, and refuses if the two paths are the same.
export GHIDRA_INSTALL_DIR=/path/to/ghidra
cp -a "$GHIDRA_INSTALL_DIR" /tmp/ghidra-test
export GHIDRA_TEST_INSTALL=/tmp/ghidra-test

# 2. The community reference decoder
git clone https://github.com/dougallj/applegpu ../applegpu
export APPLEGPU_REF_DIR=$PWD/../applegpu

# 3. Build the grammar. -l reports pattern conflicts; plain sleigh accepts them
#    silently and picks a winner arbitrarily. Every slaspec must reach exit=0.
#    The harness does this for itself when a .sla is missing or older than its
#    sources, and fails on any "cannot be distinguished" warning.
for v in g13 g14 g15 g16; do
  "$GHIDRA_INSTALL_DIR"/support/sleigh -l -e data/languages/applegpu_$v.slaspec
done

# 4. Reference decode of the oracle corpus, then this grammar's, then compare
#    The corpus is Mesa's, not this repository's: export MESA_DIR first.
python3 scripts/validation/reference_decode.py "$MESA_DIR/src/asahi/isa/test/cases.txt" > ref.tsv
scripts/validation/dump_corpus.sh data/languages G13 g13.txt
python3 scripts/validation/compare_g13.py g13.txt ref.tsv

# 5. AGX2 transcription check
scripts/validation/dump_corpus.sh data/languages G15 g15.txt
python3 scripts/validation/compare_agx2.py g15.txt "$MESA_DIR/src/asahi/isa/test/cases.txt"

# 6. Linear sweep of the real M4-class shader bodies, then the categorised
#    breakdown of §3.3. The sweep exits non-zero unless all thirteen bodies
#    produced a SWEEP line; a partial sweep scores only the survivors, which
#    raises every rate it prints.
# All three distinct grammars: G13/G14 hand-written, G15 from Mesa's AGX2.xml,
# G16 from the derivation. G14 is byte-identical to G13 and is not swept again.
scripts/validation/sweep_shaders.sh data/languages G13 sweep_g13.txt
scripts/validation/sweep_shaders.sh data/languages G15 sweep_g15.txt
scripts/validation/sweep_shaders.sh data/languages G16 sweep_g16.txt
python3 tools/derive/grammar_agreement.py sweep_g13.txt sweep_g15.txt sweep_g16.txt

# 7. The same numbers as a regression gate (skips without the two GHIDRA_ vars)
pytest tests/test_grammar_agreement.py --runslow
```
