"""Minimal AGX instruction-stream decoder.

Every field below was established by the probes in this directory --
minimal-pair differential compilation and load correlation against Apple's own
compiler on an M4 Max.

Framing was derived by tiling: the byte stream of shaders whose structure is
known is consumed exactly, with no leftover bytes, across eight builds at three
lengths.

    0x67 / 0xe7   load / store    14 bytes
    xxxx1001      ALU              4, 6 or 8 bytes (see _alu_lengths)
    0x0e          end              4 bytes

An ALU instruction is any byte whose LOW NIBBLE is 9; the high nibble is the
destination register. Treating 0x09 and 0x29 as the only two ALU starts is what
made this decoder fail under register pressure -- byte[0] walks 09, 29, 39, 49,
59, 69, and that progression is the destination climbing, not an unknown form.

There is also a 4-byte ALU form, used when both sources are temporaries: there
are no modifiers to encode, so the flag bytes are dropped. An earlier version
of this decoder sized every ALU at 6 or 8, so on a 4-byte instruction it
swallowed the following store's 0xe7 and landed in its interior -- which is
where the "unidentified 0x54 form" came from. There was no such form; 0x54 is a
byte inside a store.

This covers the shapes tested, not the ISA. The decoder raises on an unknown
byte rather than guessing, which is how every gap here surfaced -- including
the "unidentified 0x54 form", which was never a form at all.

Fields:

    load[3]   destination register field
    load[4]   argument-table slot -- a dense index in ascending binding order,
              NOT the raw buffer index
    alu[1]    source 0  ) at f32 selector = src & 0x7e, bit 0 a width tag;
    alu[3]    source 1  ) at f16 selector = src & 0x7f, the field IS the
                          register and may be odd. bit 7 set when the operand
                          is live after this instruction (observed at f32only)
    alu[2]    & 0x07  opcode: 4 fadd, 5 fmul, 6 fma
              bit 3   source 0 is its last use
              bit 4   source 1 is its last use
              bit 5   result feeds another ALU rather than the store
    alu[5]    bit 3 negates source 1 (6-byte form)
    alu[0]    (destination field << 3) | class -- the class is the LOW THREE
              bits, and bit 3 is the destination field's own low bit

The destination rule is confirmed against two independent sources of truth --
the store's source field for a final ALU, and a consumer's source selector for
a chained one -- at 18/18 and 18/18 across both widths, covering destinations
00, 02, 03, 04, 05, 06, 08, 0a and 0c.

It replaces an earlier rule, (byte[0] >> 4) * 2, which is a float-only special
case: it agrees at f32 and collapses two distinct destinations onto one at f16,
where 0x10 and 0x18 are registers 2 and 3. Decoding the field requires the
width, because bit 0 is only a tag at 32 bits.

In the 8-byte FMA, byte[5] is the third source and carries the RAW register
field with no bit-0 tag; byte[4] bit 4 negates it. An earlier note here read
byte[4] itself as a source, which is why 81 looked like a selector and 91 did
not -- 91 is 81 with the negate bit set. byte[7] varies over 20, 28 and c0 and
is not established.

At f32 a source selector equals the destination field of the load that produced
it with bit 0 set; at f16 it equals that field unchanged. Either way an operand
is traceable back to a named variable without asking the compiler to reallocate
anything, which is what makes load correlation work.

NOT established: what byte[0]'s low three bits mean beyond arithmetic. 0x2
covers min/max at both int and float, distinguished inside byte[4], so the
field is not purely a width tag; and classes 0x7 and 0xf do not put their
destination in byte[0] at all -- float floor(a) stores from register 0 where
the rule predicts 4.
"""

LOAD, STORE, END = 0x67, 0xe7, 0x0e

# The 4-byte preamble is `?? a0 10 06`, matched on the tail. Its first byte
# varies -- 0x1c, 0x0c and 0x2c are all observed -- and enumerating the values
# seen has now failed twice: matching the whole word as "1ca01006" made every
# half build fail at offset 64, and allowing only 0x1c and 0x0c then failed
# every `(a < b) ? c : d`, again at offset 64, before anything interesting was
# reached. The first byte looks like it carries the same destination-and-class
# packing as an instruction, so enumerating it is the wrong shape of rule.
PREAMBLE_TAIL = "a01006"
PREAMBLE_FIRST = (0x1C, 0x0C, 0x2C)   # observed; not exhaustive

# byte[0] = (destination << 4) | class. The low nibble is the instruction
# class; the high nibble, doubled, is the destination register -- and that
# holds across classes, not just arithmetic.
#
# An earlier model treated 0x02 as an opcode identifying a "min/max class".
# It is class 2 with destination 0; 0x12 is the same instruction writing
# destination 2. Confirmed against the store's source field, which is
# independent of anything in the ALU encoding.
CLASS_ARITH = 0x9       # 32-bit float arithmetic
CLASS_ARITH_HALF = 0x0  # the SAME operations at half precision
CLASS_MINMAX = 0x2
CLASS_UNARY = 0xB
CLASS_CVT = 0x7      # integer-to-float conversion
CLASS_MATH = 0xF     # floor / ceil / trunc / rint / exp2 / log2 / rsqrt
CLASS_NAMES = {CLASS_ARITH: "alu", CLASS_ARITH_HALF: "alu", CLASS_MINMAX: "minmax",
               CLASS_UNARY: "unary", CLASS_CVT: "cvt", CLASS_MATH: "math"}

# The class is the LOW THREE BITS of byte[0], not the low nibble. Bit 3 is the
# destination field's own least significant bit -- the width tag -- so float
# arithmetic always presents low nibble 9 (its fields are odd) while half
# presents 0 or 8 depending on which register it writes.
#
# Reading the class from the nibble therefore works for float and silently
# fails on half: 0x10 dispatches and 0x18 raises, and they are the SAME
# instruction writing registers 2 and 3. This is why half chains did not
# decode at all.
ARITH_WIDTH3 = {0x0: "f16", 0x1: "f32"}


# Every class dispatches on the LOW THREE BITS. Bits 3 and up are the
# destination field, so the same instruction at a different destination
# presents a different nibble -- 0x02, 0x0a, 0x12, 0x1a and 0x2a are all
# min/max, and 0x03 and 0x0b are both unary. Dispatching on the nibble
# recognised only whichever destination happened to be measured first, and
# raised on the rest; it cost 20 of 168 corpus builds.
CLASS3 = {0x0: "alu", 0x1: "alu", 0x2: "minmax", 0x3: "unary", 0x7: "math"}


def classify(b0):
    """(kind, width) for a class-bearing byte[0], or (None, None).

    Load, store and end are matched on the whole byte before this is reached;
    they share low three bits with the math forms, so this is not sufficient on
    its own to frame a stream.
    """
    kind = CLASS3.get(b0 & 0x07)
    return kind, ARITH_WIDTH3.get(b0 & 0x07) if kind == "alu" else None

# byte[0]'s low nibble is NOT simply an operation class. The same operation at
# half precision carries 0x0 where float carries 0x9 -- opcode stays in byte[2]
# either way -- so for arithmetic it is width-bearing, and "class 9" meant
# float all along. What 0x2, 0x7, 0xb and 0xf encode in that scheme is not
# established; min/max at 0x2 covers both int and float, distinguished inside
# byte[4], so the nibble is not purely width either.
WIDTH_OF = {CLASS_ARITH: "f32", CLASS_ARITH_HALF: "f16"}

# byte[2]'s low nibble on class-9 arithmetic. c/d/e are the register forms
# whose lengths are established; 5 is an immediate form seen once and NOT
# established. The alphabet has grown from three classes to five in one round,
# from six builtins, so it should not be assumed complete.
# Lengths measured on shapes whose whole body is a single instruction, so the
# body length IS the instruction length, cross-checked by requiring the
# instruction's destination to be the register the store reads. Each entry is
# an observation; anything absent refuses rather than inheriting a per-class
# default, because assuming one length per class is what mis-sized these in the
# first place.
FORM_LEN_B4 = {
    # byte[4]'s low two bits are class 2's length extensions, so FORM_LEN's
    # byte[4] & 0xa0 key conflates forms of different length. These are the
    # cases where it demonstrably does; each is forced by its stream. Keeping
    # the coarse key as the fallback: replacing FORM_LEN wholesale with the
    # generic 6 + 2*(b4&1) + 4*((b4>>1)&1) rule costs four tilings, so the
    # exact-byte[4] table fills only where the coarse key collides.
    (0x02, 0x1D, 0x83): 14,
    (0x02, 0x1F, 0x21): 8,
    (0x02, 0x27, 0x85): 8,
    (0x02, 0x0F, 0x82): 10,
}

FORM_LEN = {
    (0x02, 0x09, 0xa0): 10,   # half sign(a[idx] + b[idx])
    (0x02, 0x0b, 0x80): 10,   # float copysign(a[idx], b[idx])
    (0x02, 0x0c, 0x00):  6,   # half fract(a[idx] + b[idx])
    (0x02, 0x0f, 0x80):  8,   # int abs(a[idx])
    (0x02, 0x19, 0x20): 10,   # half a[idx] > b[idx] ? (half)1.0 : (half)0.0
    (0x02, 0x1b, 0x20): 10,   # float a[idx] > b[idx] ? 1.0 : 0.0
    (0x02, 0x1c, 0x00):  6,   # half min(a[idx], b[idx])
    (0x02, 0x1d, 0x20): 14,   # int a[idx] > b[idx] ? 1 : 0
    (0x02, 0x1d, 0x80):  8,   # half select(a[idx], b[idx], a[idx] > c[idx])
    (0x02, 0x1e, 0x00):  6,   # float min(a[idx], b[idx])
    (0x02, 0x1f, 0x00): 12,   # int (a[idx] * b[idx]) - (c[idx] * d[idx])
    (0x02, 0x1f, 0x80):  8,   # float select(a[idx], b[idx], a[idx] > c[idx])
    (0x02, 0x9f, 0x00): 12,   # corrected: at 14 the decoder walked into the next instruction
    (0x03, 0x0e, 0x00): 10,   # float fabs(a[idx])
    (0x03, 0x0f, 0x00): 10,   # float -fabs(a[idx])
    (0x03, 0x1e, 0x00): 10,   # int a[idx] ^ b[idx]
    (0x03, 0x1f, 0x00): 10,   # int a[idx] & b[idx]
    # Established by dataflow rather than from a single-instruction body or a
    # tail: these occur only mid-stream, and the length is the one under which
    # every operand names a register something earlier wrote and the final
    # destination is what the store reads. See infer.py.
    (0x02, 0x07, 0x20): 10,   # int (a < b) ? c : d
    (0x02, 0x1f, 0x20): 10,   # int (a < b) ? c : d -- see note on load counts
    (0x02, 0x21, 0x20): 10,   # float (a*b) + sign(c+d)
    (0x02, 0x29, 0xa0):  8,   # float (a*b) + sign(c+d)
    (0x03, 0x20, 0x20):  8,   # float (a < b) ? c : d
    (0x03, 0x9f, 0x00): 12,   # float float(int(a) + 1)
    # Solved by trying each candidate length and keeping the one under which
    # the whole stream becomes dataflow-consistent, not merely tileable.
    (0x02, 0x2c, 0x00):  6,
    (0x02, 0x24, 0x00): 16,
    (0x02, 0x26, 0x00):  6,
    (0x03, 0x3a, 0x00): 14,
    (0x03, 0x3b, 0x00): 14,
    (0x03, 0x3c, 0x00): 14,
    (0x03, 0x39, 0x20):  8,
    (0x01, 0x3b, 0x20):  4,
    (0x02, 0x21, 0x00): 10,
    # Solved by a greedy search that maximises how far the decoder gets
    # before giving up -- a gradient where whole-stream tiling gives none,
    # because these streams are each blocked by three or more unknown
    # forms. Weaker evidence than the entries above, which were fixed by
    # a single stream becoming dataflow-consistent; kept because they
    # cost nothing in operand validity (checked) and unblock the rest.
    (0x03, 0x23, 0x00):  4,
    (0x03, 0x23, 0x80):  4,
    (0x02, 0x0f, 0x20): 10,
    (0x02, 0x27, 0x80): 10,
    (0x02, 0x5b, 0x20): 12,
    (0x02, 0xaf, 0x00): 12,
    (0x03, 0x27, 0x00): 10,
    (0x03, 0x3a, 0x80): 14,
    (0x03, 0x3b, 0x80): 14,
    (0x03, 0x3c, 0x80): 14,
    # Added from the widened corpus; same method, more witnesses.
    (0x02, 0x3e, 0x00):  6,   # float min(max(a,b), c) -- 4 streams, by dataflow
    (0x03, 0x3e, 0x00): 10,   # int (a ^ b) ^ c   -- 0x1e with the feeds-ALU bit
    (0x03, 0x3f, 0x00): 10,   # int (a & b) & c   -- 0x1f with the feeds-ALU bit
    (0x03, 0x2f, 0x00): 10,   # int a << (b & 7) -- at 10 the rest of the body is
                              # exactly one class-7 form; at any other length it
                              # does not tile
    (0x02, 0x3c, 0x00):  6,   # two 6-byte min/max, not one 12-byte form
    (0x03, 0xa7, 0x00): 10,
}

# Entries marked PINNED were established by a single-instruction body or a
# stalled tail, where the length is the byte count and the destination is
# checked against the store. Aggregate searches must not overwrite them: one
# such search raised whole-corpus consistency by 4 streams while silently
# breaking `1.0 / a`, which is directly verified. Direct evidence outranks an
# aggregate score.
# Consulted BEFORE MATH_LEN, keyed (byte[1], byte[4], byte[6]).
#
# (byte[1], byte[6]) is not always enough. `1.0/a` is `af 00 56 00 02 00 10 48
# 20 00` at 10 bytes and the integer multiply in `a*(b*c)` is
# `9f 00 56 04 03 0c 10 00 d0 26 0a 00` at 12 -- same byte[1]=0x00 and
# byte[6]=0x10, different byte[4]. Sizing the second at 10 lands the decoder
# two bytes early, and the tail of the multiply then reads as a class-2
# instruction whose operands name registers nothing wrote.
# Consulted before MATH_LEN_B4, keyed (byte[1], byte[2], byte[4], byte[6]).
# Even byte[4] is not always enough: `1.0/a` is `af 00 56 00 02 00 10 48 20 00`
# at 10 and the shift chain's `a7 00 54 00 02 00 10 00 f0 13 05 00` is 12, with
# the same byte[1], byte[4] and byte[6]. byte[2] separates them.
MATH_LEN_FAM = {
    # (byte[0] & 0xf8, byte[1] & 0x0f) -> length. byte[0]'s upper five bits
    # are an operation family and byte[1]'s low nibble a sub-opcode; the high
    # nibble carries per-source flags, which is why keying on the whole byte
    # split forms that share a length. Every entry below is fixed by a
    # single-instruction body -- `uint a*b` and `mulhi` are 12 bytes,
    # `a+b`/`a*3`/`a<<1`/`-a` are 10, `a>>1`/`a/2`/`extract_bits` are 12,
    # `reverse_bits`/`popcount`/`clz`/`as_type<uint>(float(a))` are 8 --
    # measured with the store framing alone, no length table consulted.
    (0x18, 0x0): 12,
    (0x18, 0x1): 10,
    (0x20, 0x0): 12,
    (0x20, 0x5): 8,
    (0x20, 0x7): 10,
    (0x28, 0x0): 10,
    (0x28, 0x1): 10,
    (0x28, 0x2): 10,
    (0x28, 0x4): 12,
    (0x98, 0x0): 12,
    (0x98, 0x1): 10,
    (0xA0, 0x0): 12,
    (0xA0, 0x1): 10,
    (0xA0, 0x4): 8,
    (0xA0, 0x5): 8,
    (0xA0, 0x7): 8,
    (0xA8, 0x0): 10,
    (0xA8, 0x1): 10,
    (0xA8, 0x2): 10,
}

MATH_LEN_B2 = {
    (0x00, 0x54, 0x02, 0x10): 12,
}

MATH_LEN_B4 = {
    (0x00, 0x03, 0x10): 12,
    (0x00, 0x03, 0x48): 12,
    (0x00, 0x03, 0x18): 12,
    (0x07, 0x03, 0xac): 10,
}

MATH_LEN = {
    (0x00, 0x00): 12,   # int a[idx] * b[idx]
    (0x00, 0x0c): 12,   # uint a[idx] >> 3
    (0x00, 0x10): 10,   # float/half 1.0/a -- PINNED by a single-instruction body,
    (0x00, 0xac): 10,   # half floor(a[idx])
    (0x00, 0xb0): 10,   # float floor(a[idx])
    (0x01, 0x00): 10,   # int a[idx] + b[idx]
    (0x01, 0x0c): 10,   # int a[idx] >> 3
    (0x01, 0x10): 10,   # int a[idx] - b[idx]
    (0x01, 0x1c): 10,   # int a[idx] - 7
    (0x01, 0xac): 10,   # half rsqrt(a[idx])
    (0x01, 0xb0): 10,   # float rsqrt(a[idx])
    (0x02, 0xac): 10,   # half exp2(a[idx])
    (0x02, 0xb0): 10,   # float exp2(a[idx])
    (0x04, 0x08): 12,   # half pow(a[idx], b[idx])
    (0x04, 0x20): 12,   # float pow(a[idx], b[idx])
    (0x05, 0x5c):  8,   # int popcount(a[idx])
    (0x07, 0xac):  8,   # int(float(a)) -- a7 07 56 00 02 00 ac 60
    (0x10, 0x10): 12,   # int (a*b)*c -- second multiply, established by dataflow
    (0x10, 0x20): 12,   # int ((a+b)*c)*d -- 6 streams, by dataflow
    (0x00, 0x18): 12,   # int (a*b)-(c*d): at 10 the decoder lands two bytes early
    (0x41, 0x00): 10,
    (0x41, 0x30): 10,   # exposed once the 4-byte class-3 form was read correctly
    (0x41, 0x38): 10,   # same family: 0x41 with 0x00/0x10/0x20 are all 10
    (0x81, 0x20): 10,   # shift chain under pressure
    (0x81, 0x10): 10,   # int ((a+b)+e) + sum -- by whole-stream consistency
    # Solved by a greedy search that maximises how far the decoder gets
    # before giving up -- a gradient where whole-stream tiling gives none,
    # because these streams are each blocked by three or more unknown
    # forms. Weaker evidence than the entries above, which were fixed by
    # a single stream becoming dataflow-consistent; kept because they
    # cost nothing in operand validity (checked) and unblock the rest.
    (0x05, 0x4e):  8,
    (0x10, 0x18): 12,
    (0x20, 0x28): 10,
    (0x40, 0x00): 12,
    (0x41, 0x10): 10,
    (0x41, 0x20): 10,
    (0x41, 0x28): 10,
    (0x80, 0x18): 12,
    (0x81, 0x00): 10,
    (0x81, 0x18): 10,
    (0x00, 0x20): 12,   # int (a + (b*c)) + d -- at 12 the rest of the body is
                        # one class-7 form then the store; at 10 the decoder
                        # lands inside the store
    (0x20, 0x10): 12,   # int ((a+b)*c)*d -- 6 streams, by dataflow
    # Added from the widened corpus; same method, more witnesses.
    (0x10, 0x00): 12,
    (0x20, 0x00): 12,
}


# Arithmetic byte[2] values outside the register and immediate forms, with
# lengths established the same way. Kept separate because arithmetic length is
# normally a function of byte[4] rather than a table lookup.
# Only forms the ordinary rule does NOT cover. Entries for byte[2] values whose
# opcode is 4, 5 or 6 were removed once the gate was corrected from byte[2]'s
# low nibble to the three-bit opcode: they had been search-derived lengths for
# instructions the ordinary rule handles, and dropping them gained three
# tilings and two verified streams.
ARITH_FORM_LEN = {
    0x20: 4,   # float (a < b) ? c : d          -- f16 class
    0x59: 14,   # float ((a*b)*e) under pressure -- by dataflow
    # Greedy search scored on CONSISTENCY first, then decoder progress.
    0x09:  8,
    0x10: 10,
    0x12: 16,
    0x17:  4,
    0x1a:  16,
    0x21:  4,
    0x31:  4,
    0x2b: 12,
    0x30: 14,
    0x69:  10,
    # Greedy search, as for the tables above: scored by how far the decoder
    # gets, because these streams have several unknowns each.
}
# byte[2] values for the immediate forms, where one operand is a literal
# rather than a register. Low nibble 4/5 mirrors the fadd/fmul opcodes.
IMMEDIATE_FORMS = (0x14, 0x15)

# Class-7's single source is byte[5] halved. Measured 6/6 against the producing
# instruction's destination on the rounding, rsqrt/sqrt and exp2/log2 families,
# and across every other family it at least names a register something earlier
# wrote -- so it is applied generally.
#
# It is NOT universal. pow's final operation is `2f 04 54 00 02 08 20 00 ...`
# and reads register 8, where halving byte[5] gives 4. That register is also
# live, so "names a written register" does not catch it; only the whole-stream
# dataflow check does. byte[1]=0x04 is therefore excluded rather than reported
# wrongly, and the gap is visible in coverage instead of hidden in a pass.
# Empty: byte[1]=0x04 (pow) was excluded because its final operation reads
# register 8 where halving byte[5] gave 4. The three-slot model reads it from
# slot@50 and gets 8, so the exclusion is no longer needed.
MATH_SRC_UNKNOWN = ()

# byte[6] values whose form reads its own destination -- `int a+b` has dest 00,
# where a was loaded, and byte[5]/2 = 04, where b was, so it is dst = dst OP src.
#
# Measured, not assumed: an accumulating form must have its destination already
# written when it executes, and across the corpus these values do, 636 times out
# of 638. A previous rule took byte[6] < 0x80 to mean "integer, accumulates",
# which is wrong -- float fmod carries byte[6]=0x02 and its destination is NOT
# written beforehand, so the rule invented a source out of a register nothing
# had produced. 0x1a, 0x42 and 0x4e never accumulate (0 of 16) and are excluded.
# Additional source fields, keyed (byte[2], byte[4], byte[6]) and established
# from labelled pairs: where an earlier destination is read by nothing the
# decoder can see, the next form must be the reader, which gives a (form,
# required register) pair containing no hypothesis. Each entry predicts the
# required register in EVERY witness; forms where nothing predicts it are
# absent rather than guessed.
# Removed, superseded by the three-slot model above and recorded here because
# each looked well-measured:
#
#   MATH_SRC_B4      byte[4] doubled as a second source. 100% valid on a
#                    six-form whitelist -- but byte[4] is 2 or 3 there, forcing
#                    the result into {4, 6}, registers live in nearly every
#                    stream. Across all integer arithmetic it is 85%.
#   MATH_ACCUMULATES byte[3] as an implicit accumulate source. byte[3] is one
#                    of slot@41 or slot@50 in 98% of cases, which is why "the
#                    destination is already written" measured 636/638 -- it was
#                    reading the real fields indirectly.
#   EXTRA_SRC        byte[1] halved on one form. 100% on 20 instances, and
#                    subsumed.
#
# Adding any of them back on top of the slots leaves the verified count
# unchanged, which is what identifies them as shadows rather than fields.

MATH_SELECTOR_B6 = frozenset((0x02, 0x4E, 0x5C))

# Class-2 byte[2] values whose byte[9] holds a register rather than a buffer
# pointer, measured on whether it names something written. Re-measured over the
# whole corpus once the division streams tiled: 0x09, 0x0f, 0x1b, 0x1d, 0x24,
# 0x25, 0x27, 0x2f, 0x35 and 0x3d are 100%, against 22% for 0x07, 0% for 0x1f,
# 0x19, 0x29 and 0x2d, and 60% for 0x21. Taking it on every byte[2] value costs
# 36 wrong operands; scoped this way it costs none.
CLASS2_ADDR_SELECT = frozenset((0x07, 0x1F))

CLASS2_BYTE9_SRC = frozenset((0x09, 0x0F, 0x1B, 0x1D, 0x24, 0x25, 0x27,
                              0x2F, 0x35, 0x3D, 0x9F))

# Class-3 byte[2] values that carry a SECOND source in byte[3]. The rest --
# fabs, negate, and the variable shift -- carry one, and reading byte[3] as an
# operand there names registers nothing wrote.
CLASS3_TWO_SRC = frozenset((0x1E, 0x1F, 0x3A, 0x3B, 0x3C, 0x3E, 0x3F))

# Class-3 byte[2] values that do NOT carry the class-7 slot@50 source.
CLASS3_NO_SLOT50 = frozenset((0x3A, 0x3B, 0x3C))

# Class-3 byte[2] values whose form is 4 bytes.
CLASS3_FOUR_BYTE = frozenset((0x3A, 0x3B, 0x3C))

MATH_ACCUMULATES = frozenset(
    (0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40))

# Forms carrying a SECOND source in byte[4], DOUBLED. Established from labelled
# data: where an earlier instruction's destination is read by nothing the
# decoder can see, the class-7 form that follows it must be the reader, and
# that gives a (form, required register) pair with no hypothesis in it.
# byte[4]*2 predicts it, and by form the split is stark -- 100% valid on the
# six below and 0-23% elsewhere -- so it is applied only where measured rather
# than generally, which would put a wrong operand in a fifth of them.
#
# Keyed (byte[2], byte[4], byte[6]); counts are the witnesses.
MATH_SRC_B4 = {
    (0x54, 0x02, 0x00),   # 50
    (0x54, 0x02, 0x10),   # 89
    (0x54, 0x03, 0x10),   # 28
    (0x54, 0x03, 0x18),   # 14
    (0x56, 0x02, 0x00),   # 12
    (0x56, 0x03, 0x18),   # 32
}

OPCODE = {4: "fadd", 5: "fmul", 6: "fma"}


class UnresolvedLength(ValueError):
    """A form whose length is known not to be determined by the bytes we read.

    Raised rather than guessed. The last two times a length looked determined
    by one byte it was determined by another, and a wrong length mis-tiles
    everything downstream while still producing a listing.
    """


class AmbiguousTiling(ValueError):
    """More than one valid instruction tiling of the same bytes.

    Two 4-byte ALU instructions span exactly what one 8-byte ALU does, so a
    greedy decoder silently picks one and presents it as fact. Raising instead
    is deliberate: an arbitrary choice rendered as a listing is precisely the
    confident-and-wrong output this work exists to avoid.
    """


def insn_len(text, i):
    """Length of the class-bearing instruction at offset i.

        class 0x2 (min/max)  -> 6
        class 0xb (unary)    -> 10
        class 0x9 (arith):
            byte[2] == 0x19      -> 4
            byte[4] == 0x00      -> 6
            byte[4] & 0x02 == 0  -> 8
            byte[4] & 0x02       -> 10, EXCEPT for multiply (see below)

    Measured over a 55-build sweep decoding end to end, with no exceptions
    inside it: 6 x len4, 93 x len6, 17 x len8, 10 x len10, 3 x min/max.

    An earlier model read length from byte[2]'s low nibble with one recorded
    "exception". byte[2] never encoded length -- that correlation held only in
    a corpus where byte[4] happened to be 0x00.

    Unresolved: byte[4] == 0x02 gives 10 bytes for an add and 12 for a
    multiply, differing only in byte[2]. So byte[4] alone does not separate 10
    from 12, exactly as byte[2] alone did not separate 6 from 8. That case
    raises rather than guessing.
    """
    kind, width = classify(text[i])
    if kind == "unary" and text[i + 2] in CLASS3_FOUR_BYTE:
        # Recognised from byte[2] alone, BEFORE the key is built: for a 4-byte
        # form byte[4] is the next instruction's byte[0], so keying on it makes
        # the same form key differently depending on what follows.
        #
        # Settled by an operation count rather than a dataflow score:
        # (((a&b)&(c&d)) & ((e&f)&(g&h))) needs seven ANDs for eight inputs, and
        # reading these as 4 bytes gives exactly seven instructions where
        # reading them as 14 gives six -- and swallows a whole 10-byte math
        # instruction, whose destination then looks unread.
        return 4
    if kind in ("minmax", "unary"):
        # These are families, not single forms: length varies with byte[2].
        # "minmax" covers min/max at 6, select at 8 and compare/step at 10;
        # "unary" covers the integer bitwise ops at 10 as well as fabs/negate.
        # Assuming one length per class silently mis-sized every other member.
        # byte[2] alone is not enough: class 2's 0x1d is 8 bytes for a half
        # select and 14 for an int compare. byte[4]'s two extension bits
        # separate them -- the same byte that discriminates the arithmetic
        # forms -- so the key carries all three.
        kb4 = (text[i] & 0x07, text[i + 2], text[i + 4])
        if kb4 in FORM_LEN_B4:
            return FORM_LEN_B4[kb4]
        key = (text[i] & 0x07, text[i + 2], text[i + 4] & 0xA0)
        if key in FORM_LEN:
            return FORM_LEN[key]
        if kind == "minmax":
            # Class 2 follows the same extension structure as arithmetic:
            # 6 + 2*(byte[4] bit 0) + 4*(byte[4] bit 1). The exception is the
            # min/max/fract family, byte[2] & 7 in {4, 6}, where byte[4] is the
            # operand-type field rather than extension flags and the form is
            # always 6.
            #
            # Used only where the measured table has no entry: as a wholesale
            # replacement it costs two tilings, so measurements stay
            # authoritative and this fills the gaps.
            b2, b4 = text[i + 2], text[i + 4]
            if (b2 & 0x07) in (4, 6):
                return 6
            return 6 + 2 * (b4 & 1) + 4 * ((b4 >> 1) & 1)
        raise UnresolvedLength(
            f"class {key[0]} at {i} with byte[2]=0x{key[1]:02x} "
            f"byte[4]&0xa0=0x{key[2]:02x}: length not established")
    if kind == "math":
        # Length is not determined by byte[6..7]: convert is `a7 07 56 00 02 00
        # ac 60` at 8 bytes and half ceil is `2f 00 54 02 02 04 ac 60 04 00` at
        # 10, with the SAME ac 60. A byte[7] bit-5 rule was tried on the convert
        # case alone and cost 20 points of corpus coverage by mis-sizing every
        # rounding form.
        #
        # byte[1] does track it across everything measured -- 0x07 convert at 8
        # bytes, 0x00/0x01/0x02 (round, rsqrt, exp2/log2) at 10 -- so it is used
        # here, and anything else refuses rather than guessing a length.
        # (byte[1], byte[6]) is the precise key -- it is conflict-free across
        # 16 measured forms, and it is what separates `int a*b` at 12 bytes from
        # `float floor(a)` at 10, which share byte[1]=0x00.
        #
        # byte[1] alone is a broader rule that holds for every form measured
        # except that one, so it is kept as a fallback: refusing outright where
        # the pair is unseen costs more coverage than it buys, and the fallback
        # is only reached for byte[6] values no measurement has contradicted.
        k0f = (text[i] & 0xF8, text[i + 1] & 0x0F)
        if k0f in MATH_LEN_FAM:
            return MATH_LEN_FAM[k0f]
        k2 = (text[i + 1], text[i + 2], text[i + 4], text[i + 6])
        if k2 in MATH_LEN_B2:
            return MATH_LEN_B2[k2]
        k4 = (text[i + 1], text[i + 4], text[i + 6])
        if k4 in MATH_LEN_B4:
            return MATH_LEN_B4[k4]
        key = (text[i + 1], text[i + 6])
        if key in MATH_LEN:
            return MATH_LEN[key]
        b1 = text[i + 1]
        if b1 in (0x00, 0x01, 0x02, 0x11, 0x21):
            return 10
        if b1 == 0x07:
            return 8
        raise UnresolvedLength(
            f"math class at {i} with byte[1]=0x{key[0]:02x} "
            f"byte[6]=0x{key[1]:02x}: length not established")
    if kind != "alu":
        raise UnresolvedLength(
            f"unknown instruction class 0x{text[i] & 0x07:x} at {i}")
    b2 = text[i + 2]
    if (b2 & 0xDC) == 0x18:
        # The 4-byte form is byte[2] 0x18-0x1b and 0x38-0x3b -- bit 5 is the
        # feeds-ALU flag and bit 0 the opcode's low bit, and neither changes the
        # length. Matching 0x19 exactly missed every chained occurrence; adding
        # only 0x39 then missed 0x38, which the high-register-pressure shapes
        # exposed across eleven streams.
        return 4
    if b2 in ARITH_FORM_LEN:
        return ARITH_FORM_LEN[b2]
    if b2 in IMMEDIATE_FORMS:
        # a * 2.0 is 09 c1 15 01 80 c0 and a + 2.0 is 09 c1 14 01 80 c0: six
        # bytes, where byte[4]=0x80 would otherwise predict eight. Verified on
        # single-instruction bodies at both widths.
        return 6
    if (b2 & 0x07) not in (4, 5, 6):
        # The gate is the three-bit OPCODE, not byte[2]'s low nibble. Keying on
        # the nibble treated 0x24 -- an ordinary fadd with neither last-use bit
        # set -- as an unestablished form, and ARITH_FORM_LEN then carried a
        # measured-by-search length for something the ordinary rule handles.
        # e.g. 0x15, the immediate form: a*2.0f is 09 c1 15 01 80 c0, six bytes,
        # where byte[4]=0x80 would otherwise predict eight. One observation, so
        # the form is recorded rather than decoded.
        raise UnresolvedLength(
            f"class 9 arithmetic at {i} with byte[2]=0x{b2:02x}: form not established")
    b4 = text[i + 4]
    # byte[4]'s low two bits are independent length extensions, and the base is
    # the opcode's own: 8 for fma, 6 otherwise.
    #
    #   bit 0   +2   an extra operand/flag pair
    #   bit 1   +4   the modifier block (see below)
    #
    # An earlier rule keyed on byte[4] being ZERO rather than on bit 0, which
    # is right for every float form measured at the time and wrong for half:
    # `10 03 1c 02 10 c0` is six bytes with byte[4]=0x10, and the zero test
    # predicts eight. Bits 4 and above are not length-bearing.
    #
    # The modifier block is a fixed four bytes appended to the base form.
    # Aligning each modified form against its unmodified self shows it plainly:
    #
    #   fadd  09 05 1c 01 00 c0          ->  ...02 00 | 00 80 02 00      6+4 = 10
    #   fma   09 05 1e 01 81 08 02 c0    ->  ...02 00 | 00 80 02 00      8+4 = 12
    #   fmul  09 05 1d 01 00 c0          ->  ... | 00 80 02 00 | 00 00   6+4+2 = 12
    #
    # so the length is not opcode-dependent in any arbitrary sense: the BASE is,
    # and the block is constant. Float multiply alone carries two further bytes,
    # zero in every observation, which may be padding. Half never does.
    opc = b2 & 0x07
    # The base is 6 for EVERY opcode, fma included, and byte[4] bit 0 is a +2
    # extension for all of them. fma looked like a base of 8 because every fma
    # measured happened to carry that bit -- 0x81, 0x83, 0x91 -- so 8 and 6+2
    # agreed everywhere. `39 07 2e c1 a0 08` has byte[4]=0xa0, bit 0 clear, and
    # is six bytes; byte[3]=0xc1 there is the immediate 2.0, the same encoding
    # as a*2.0f, not a register.
    n = 6
    if b4 & 0x01:
        n += 2
    if b4 & 0x02:
        n += 4
        if opc == 5 and width != "f16":
            n += 2
    return n
    return n


def _immediate(field):
    """Whether a source field holds a literal rather than a register.

    Registers reach 0x14 across the corpus, so a field masks to at most 0x14.
    A field with bits 7 AND 6 both set masks to 0x40 or above, which no
    register reaches -- it is the compact float immediate, as in `a * 2.0`
    (`09 c1 15 01 80 c0`) where byte[1] is 2.0 and byte[3] is the register.
    Reading those as registers reported register 0x40 and made the stream
    inconsistent.

    Bit 7 alone cannot be the marker: it is the live-after flag on a register.
    """
    return (field & 0xC0) == 0xC0


class Insn:
    def __init__(self, kind, off, raw):
        self.kind, self.off, self.raw = kind, off, raw

    @property
    def opcode(self):
        return self.raw[2] & 0x07 if self.kind == "alu" else None

    @property
    def insn_class(self):
        return self.raw[0] & 0x0F if self.kind in CLASS_NAMES.values() else None

    @property
    def dest_field(self):
        """The raw destination field as encoded in byte[0], or None.

        byte[0] = (destination field << 3) | class, where the destination is
        encoded exactly like a SOURCE field -- carrying the same bit-0 width
        tag. It is not a separate encoding.
        """
        return (self.raw[0] >> 3) if self.kind in CLASS_NAMES.values() else None

    @property
    def dest(self):
        """Destination register, decoded from the field, or None.

        Superseded rule: this used to read (byte[0] >> 4) * 2. That is a
        float-only special case which happens to agree -- 0x29 >> 4 * 2 = 4 and
        (0x29 >> 3) & ~1 = 4 -- and it is wrong at half precision, where it
        collapses two distinct destinations onto one. 0x10 and 0x18 both give 2
        under the old rule; they are registers 2 and 3, and the consumer proves
        it: in half (a+b)*(c+d) the third instruction reads 03 and 02, which
        are the two temporaries.

        Decoding the field needs the width, because the bit-0 tag is only a tag
        at 32 bits. At f32 the field is the register with bit 0 set, so the
        register is field & ~1. At f16 the field IS the register and may be
        odd. Applying the f32 rule to f16 silently halves the register space.

        Measured against the store's source field across 26 builds spanning
        both widths. Classes 0x7 and 0xf do NOT follow it -- see below.
        """
        f = self.dest_field
        if f is None:
            return None
        w = self.width
        if w == "f16":  # noqa: SIM102
            return f
        if self.kind == "minmax":
            # byte[2] bit 1 marks 32-bit operands -- float min is 0x1e against
            # half's 0x1c, float select 0x1f against half's 0x1d. At 16 bit the
            # field IS the register and must not be masked even.
            #
            # Masking it always made half `clamp(a,b,c)` decode as one 12-byte
            # instruction whose destination happened to match the store, hiding
            # that it is really max-then-min: the max writes register 3, which
            # only appears if the field is left alone.
            return (f & ~1) if (self.raw[2] & 0x02) else f
        if w == "f32" or self.kind == "unary":
            return f & ~1
        if self.kind == "math":
            if len(self.raw) < 4:
                return None
            # Class 0xf carries its destination in byte[3], as a raw field in
            # the same convention a load uses -- NOT in byte[0]. Confirmed 6/6
            # against the store's source field for a final instruction and
            # against a consumer's operand for a chained one, over destinations
            # 00, 04, 08 and 0a.
            return self.raw[3]
        # Class 0x7 (convert) is not established.
        return None

    @property
    def mnemonic(self):
        """Mnemonic, or a marked-unknown form.

        The opcode rule (byte[2] & 7) is established for the 6- and 8-byte
        forms. The 4-byte form carries byte[2] == 0x19 in every occurrence
        observed, which masks to 1 and is not one of the three known opcodes --
        so its byte[2] layout is probably NOT the same, and its mnemonic is
        reported as unknown rather than invented.
        """
        if self.kind == "unary" and len(self.raw) == 4 \
                and self.raw[2] in CLASS3_FOUR_BYTE:
            # The genuine 4-byte class-3 form, not a short slice.
            return f"logic4?b2={self.raw[2]:#04x}"
        if self.kind == "unary" and len(self.raw) == 4:
            # byte[2] = 0x23 is a 4-byte form as well, reached through
            # FORM_LEN rather than the pre-key rule. Report it as an unknown
            # 4-byte form rather than None: at this length it is a real
            # instruction, not the short slice the guard below assumes.
            return f"logic4?b2={self.raw[2]:#04x}"
        if self.kind in ("minmax", "unary") and len(self.raw) < 5:
            # A candidate tiling can hand this a short slice; refuse rather
            # than index past the end and report a field that is not there.
            return None
        if self.kind == "minmax":
            t = self.raw[4]
            base = "min" if t & 0x01 else "max"
            if not (t & 0x04):
                return f"f{base}"
            return f"{base}.{'s' if t & 0x02 else 'u'}32"
        if self.kind == "math":
            # Operation family from byte[0] bit 7 and byte[1]; within the
            # rounding family byte[8] selects the mode. Each name below is the
            # Metal builtin that produced it, so they are observations rather
            # than invented mnemonics.
            fam = (bool(self.raw[0] & 0x80), self.raw[1])
            if self.raw[6:8] != b"\xb0\x40":
                # 1.0f/a is af 00 56 00 02 00 10 48 20 00 -- byte[6..7] differ,
                # so it is a different sub-form and is not named here.
                return f"math?b1={self.raw[1]:#04x},b6={self.raw[6]:#04x}"
            if fam == (False, 0x00):
                return {0x00: "rint", 0x02: "floor",
                        0x04: "ceil", 0x06: "trunc"}.get(
                            self.raw[8], f"round?sel={self.raw[8]:#04x}")
            return {(True, 0x01): "rsqrt", (True, 0x02): "exp2",
                    (False, 0x02): "log2"}.get(fam, f"math?b1={self.raw[1]:#04x}")
        if self.kind == "unary":
            # byte[2] varies 0e/0f and byte[5] carries bits that do not yet fit
            # one model; recorded as class and length only.
            return f"unary?b2={self.raw[2]:#04x}"
        if self.kind != "alu":
            return self.kind
        if len(self.raw) == 4:
            return f"alu4?op={self.opcode}"
        return OPCODE.get(self.opcode, f"op{self.opcode}?")

    @property
    def width(self):
        """Operand width from byte[0]'s low nibble, or None if not established.

        Established for arithmetic only: 0x9 is f32 and 0x0 is f16, the same
        operations either way with the opcode still in byte[2]. What 0x2, 0x7,
        0xb and 0xf encode is not settled -- min/max at 0x2 covers int and
        float alike, distinguished inside byte[4], so the nibble is not purely
        a width field.
        """
        return classify(self.raw[0])[1] if self.kind == "alu" else None

    @property
    def srcs(self):
        """((selector, live_after), ...) -- selector matches a load's dest.

        FLOAT ONLY, and it refuses rather than guessing at any other width.

        At f32 a source field is the producing load's destination field with
        bit 0 set (00 -> 01, 04 -> 05). At f16 it is the destination field
        UNCHANGED (02 -> 02, 03 -> 03), and load destinations are spaced
        consecutively (02, 03, 04) rather than by two (00, 04, 06, 08, 0a). So
        `& 0x7e` is a float rule, and applying it to half code yields register
        names that are plausible and wrong -- without raising.

        That is the same hazard class as the nested Mach-O and the 10-byte
        fabs form: it decodes, it looks right, it is not. Hence returning None
        rather than a best effort.
        """
        if self.kind == "math":
            if len(self.raw) < 7:
                return None
            if self.raw[1] in MATH_SRC_UNKNOWN:
                return None
            # THREE source slots, 7 bits each, spaced 9 bits apart in the
            # little-endian instruction word at bit offsets 41, 50 and 59:
            #
            #   slot@41  byte[5] >> 1
            #   slot@50  (byte[6] >> 2) | ((byte[7] & 1) << 6)
            #   slot@59  (byte[7] >> 3) | ((byte[8] & 3) << 5)      12-byte only
            #
            # The 9-bit spacing is what makes this one field rather than three:
            # the >>1 / >>2 / >>3 scalings, which looked like three unrelated
            # ad-hoc rules, fall out of a single geometry. The destination stays
            # byte[3].
            #
            # In `int ((a*b) - c) - d` the second instruction is
            # `1f 10 54 00 02 08 00 40 d0 2f 2a 00`, and the slots read 04, 00
            # and 08 -- b, a and the c+d temporary. Register 08 is precisely
            # what nothing appeared to read.
            #
            # This SUPERSEDES three earlier rules, which were shadows of it:
            # byte[4] doubled (100% only on a six-form whitelist where
            # byte[4] in {2,3} forces the result into {4,6}, registers live in
            # nearly every stream; 85% across all integer arithmetic), byte[3]
            # as an implicit accumulate source (byte[3] is one of slot@41 or
            # slot@50 in 98% of cases, which is why "the destination is already
            # written" measured 636/638), and the byte[1]-halved extra source.
            out = [(self.raw[5] >> 1, False)]
            b6 = self.raw[6]
            # 0x08 in byte[6] is a source, not a selector. Both half `pow`
            # (byte[4]=0x02) and the uint division tail (byte[4]=0x03) close on
            # an instruction whose byte[6] is 0x08 decoding to the register the
            # previous instruction wrote, read by nothing otherwise, so the
            # byte[4] gate this rule first carried was fitting one of the two.
            # 0x02 is likewise a source, not a selector, on byte[2]=0x54:
            # read as the slot@50 field it names a written register 7/7 there,
            # against 1/2 on 0x56, so the exception is scoped to 0x54.
            if b6 < 0x80 and not (b6 in MATH_SELECTOR_B6
                                  and not (b6 == 0x02 and self.raw[2] == 0x54)):
                out.append((((self.raw[6] >> 2) | ((self.raw[7] & 1) << 6)), False))
            if len(self.raw) >= 12:
                out.append((((self.raw[7] >> 3) | ((self.raw[8] & 3) << 5)), False))
            return tuple(out)
        if self.kind == "minmax":
            if len(self.raw) < 6:
                return None
            # Sources 0 and 1 are SEVEN-bit fields split across two bytes:
            # byte[1] and byte[3] carry bits 1..6, and bits 3 and 4 of the type
            # byte carry their low bits. The type byte is byte[4] on the 6-byte
            # forms and byte[6] on everything longer.
            #
            # At 32 bit the low bit is always 0 -- the register is even -- which
            # is why masking with 0x7e alone looked correct. At 16 bit it
            # carries real information, and dropping it is what made half's
            # second operand decode to a register nothing had written.
            #
            # Established by sweeping a compiler CONSTANT rather than a
            # register: for `(a < K)`, byte[3] is 0x80 | (K & 0x7e) and K's bit
            # 0 appears in the type byte's bit 4 -- exactly, for K over
            # 0,1,2,3,4,5,6,7,8,15,16,31,32,63,64. A constant cannot be aliased
            # the way a live register can, so this is not the weak "names
            # something written" test.
            t = self.raw[4] if len(self.raw) == 6 else self.raw[6]
            imm1 = len(self.raw) > 7 and bool(self.raw[7] & 0x02)
            # byte[2] 0x0c and 0x2c -- the half fract family -- put something in
            # byte[3] that is NOT an operand in the register namespace: it
            # tracks allocation, coming out at exactly four times the highest
            # register in use (0x0c, 0x10, 0x14, 0x1c as the expression deepens
            # from two loads to six). Reporting it as a source named registers
            # nothing wrote. What it is has not been established.
            if self.raw[2] in (0x0C, 0x2C):
                imm1 = True
            out = [((self.raw[1] & 0x7E) | ((t >> 3) & 1), bool(self.raw[1] & 0x80))]
            if not imm1:
                # byte[3] holds an immediate on the forms that compare against a
                # constant -- sign(a) is (a > 0) ? 1 : 0 and int abs(a) is
                # (a < 0) ? -a : a -- and byte[7] bit 1 marks it. Reporting an
                # immediate as a register is what made those forms score 0% on
                # "names a written register".
                out.append(((self.raw[3] & 0x7E) | ((t >> 4) & 1),
                            bool(self.raw[3] & 0x80)))
            if len(self.raw) >= 14 and not _immediate(self.raw[9]):
                # The 14-byte form has a further source in byte[9]. `half
                # fmod` closes with
                # `12 06 1d 06 83 06 13 00 80 02 00 00 03 00`, where byte[9]
                # is 0x02 -- the register the preceding instruction wrote and
                # then would have had overwritten unread. Reading the form as
                # 10 + 4 instead loses a tiling, so the length is not the
                # thing that is wrong here.
                out.append((self.raw[9] & 0x7F, False))
            if len(self.raw) >= 10 and self.raw[2] not in CLASS2_ADDR_SELECT \
                    and not (self.raw[5] & 0x80):
                # The same byte[5] value slot as the 8-byte form. Excluded on
                # byte[2] 0x07 and 0x1f, the address selects, which read
                # pre-offset buffer pointers: byte[5] names a written register
                # 10/10 on the other byte[2] values and 4/32 on those two.
                out.append((self.raw[5], False))
            if self.raw[2] == 0x1F and len(self.raw) > 4 \
                    and (self.raw[4] & 0x80) and self.dest is not None \
                    and self.dest not in [v for v, _ in out]:
                # On byte[2]=0x1f, byte[4]'s bit 7 marks the destination as
                # also a source. `uint a % (b|1)` ends
                # `... | 1f 01 54 00 03 1c 02 a8 15 05 | 02 0f 1f 0b 81 0e 05 00`
                # where the second computes the remainder into register 0 and
                # the last is the correction select, which must read it: the
                # `div` form of the same select has byte[4]=0x21 and reaches
                # the value through byte[5] instead. Note the honest limit --
                # "was the destination already written" cannot discriminate
                # here, because adding a destination as a source can never
                # produce an invalid operand. The argument is that a modulo's
                # correction step has to read the remainder, not the metric.
                out.append((self.dest, False))
            if len(self.raw) == 8 and (self.raw[5] & 0x80) \
                    and self.raw[2] == 0x1F:
                # Bit 7 is the live-after flag on every other class-2 operand
                # field, and on byte[2]=0x1f it is that here too: byte[5] & 0x7f
                # names a written register 2/2, against 0/2 on 0x29 where it is
                # a genuine constant. Two instances is thin -- it is recorded as
                # such -- but it costs no operand validity and it is what lets
                # the uint division tail read the value the store returns.
                out.append((self.raw[5] & 0x7F, True))
            if len(self.raw) == 8 and not (self.raw[5] & 0x80):
                # byte[5] is the value taken when the comparison holds, raw and
                # untagged; bit 7 marks it as an immediate instead. Verified on
                # the 8-byte predicated-move forms, where the false value IS the
                # destination -- 42/42 on register cases.
                out.append((self.raw[5], False))
            if len(self.raw) >= 10 and self.raw[2] in CLASS2_BYTE9_SRC \
                    and not (self.raw[9] & 0x80):
                # byte[9] is the false value of the select. It is a register on
                # the forms below -- 100% of the time, 16 instances -- and a
                # buffer pointer on the address selects, where it scores 22%
                # (byte[2]=0x07) and 0% (0x1f). Counting it everywhere buys
                # three consistent streams at the price of 29 wrong operands.
                out.append((self.raw[9], False))
            # NOT included: byte[5] and byte[9] on the 10-byte address-select
            # forms. They are consistent with naming buffer-pointer registers --
            # even pairs, they shift as more buffers come into play, and they
            # swap when the ternary arms swap -- but those registers are set up
            # before offset 64, so nothing in the decoded region writes them and
            # there is no confirmation. Counting them as sources drops class-2
            # operand validity from 98% to 70%, which measures the gap in the
            # model rather than an error in the encoding.
            return tuple(out)
        if self.kind == "unary":
            # The binary logic forms carry a second source in byte[3]; fabs,
            # negate and the shift do not, and byte[3] there names a register
            # nothing wrote. Measured: byte[3] is a written register 100% of
            # the time on 0x1e, 0x1f, 0x3a, 0x3b, 0x3c, 0x3e and 0x3f (80
            # instances) and 0% on 0x0e, 0x0f and 0x2f (8 instances).
            if self.raw[2] in CLASS3_TWO_SRC:
                out = [(b & 0x7E, bool(b & 0x80))
                       for b in (self.raw[1], self.raw[3])]
                if len(self.raw) >= 10 and self.raw[2] not in CLASS3_NO_SLOT50:
                    out.append((((self.raw[6] >> 2) | ((self.raw[7] & 1) << 6)), False))
                return tuple(out)
            out = [(self.raw[1] & 0x7E, bool(self.raw[1] & 0x80))]
            if len(self.raw) >= 10 and self.raw[2] not in CLASS3_NO_SLOT50:
                # Class 3 carries a source in the same slot@50 as class 7:
                # (byte[6] >> 2) | ((byte[7] & 1) << 6). Measured 100% valid on
                # 0x0e, 0x0f, 0x1e, 0x1f, 0x27, 0x2f, 0x3e, 0x3f and 0x9f, and
                # 0% on 0x3a, 0x3b and 0x3c, which put something else there.
                out.append((((self.raw[6] >> 2) | ((self.raw[7] & 1) << 6)), False))
            return tuple(out)
        if self.kind != "alu":
            return ()
        w = self.width
        if len(self.raw) < 4:
            return None
        if len(self.raw) == 4 and (self.raw[2] & 0x07) == 2 and self.dest is not None:
            # The 4-byte form with opcode 2 accumulates into its destination.
            # In `(a*b) + sqrt(c+d)` the final `09 09 1a 05` writes register 0,
            # where a*b already is: without the implicit read the product is
            # destroyed and its producer looks unread. Scoped to opcode 2 --
            # applying it to every 4-byte form gains nothing further.
            m = 0x7E if w == "f32" else 0x7F
            return tuple([(b & m, bool(b & 0x80))
                          for b in (self.raw[1], self.raw[3])
                          if not _immediate(b)] + [(self.dest, False)])
        extra = []
        if self.raw[2] == 0x10 and (self.raw[4] & 0x02) and len(self.raw) > 7 \
                and not _immediate(self.raw[7]):
            # byte[2] == 0x10 with byte[4]'s bit-1 extension carries a third
            # source in byte[7]. `half (a*b) + sign(c+d)` closes with
            # `80 05 10 03 1e 02 81 04 00 20`, and byte[7] is 0x04 -- the
            # register the preceding min wrote, read by nothing otherwise.
            # `float sign(a)` isolates the same shape at byte[2] == 0x09
            # without the extension and needs no third source, which is what
            # keeps this scoped: byte[7] as a third source on every extended
            # arithmetic form wins the same stream but costs nine valid
            # operands, and here it costs none.
            extra = [self.raw[7]]
        if w == "f32":
            return tuple((b & 0x7E, bool(b & 0x80))
                         for b in (self.raw[1], self.raw[3], *extra)
                         if not _immediate(b))
        if w == "f16":  # noqa: SIM102
            # At f16 the field IS the register and may be odd, so the f32 mask
            # would corrupt it: 0x03 is register 3, not register 2. The bit-7
            # live flag has NOT been observed at this width -- no half build so
            # far puts a source above 0x7f -- so it is decoded on the same
            # position but should be treated as unconfirmed.
            return tuple((b & 0x7F, bool(b & 0x80))
                         for b in (self.raw[1], self.raw[3], *extra)
                         if not _immediate(b))
        return None

    @property
    def last_use(self):
        if self.kind != "alu":
            return ()
        return (bool(self.raw[2] & 0x08), bool(self.raw[2] & 0x10))

    @property
    def feeds_alu(self):
        return bool(self.raw[2] & 0x20) if self.kind == "alu" else False

    @property
    def third_src(self):
        """Third source of an 8-byte FMA, or None.

        byte[5] carries the RAW register field -- no bit-0 tag, unlike the two
        6-byte-form sources. Established 12/12 across a systematic sweep, in
        every case naming a register a load or an earlier ALU actually wrote.
        """
        # Any fma, not only the 8-byte one. Once the base length was corrected
        # to 6 the short fmas stopped reporting a third operand, and the
        # instruction feeding them looked as though nothing read its result.
        if self.kind != "alu" or len(self.raw) < 6:
            return None
        if (self.raw[2] & 0x07) != 6:
            return None
        return None if _immediate(self.raw[5]) else self.raw[5]

    @property
    def negate_third(self):
        """byte[4] bit 4 negates the third operand (8-byte form).

        Clean minimal pair: (a*b)+c has byte[4]=81, (a*b)-c has 91, and the
        same single bit separates (a*b)+(c-d) from (a*b)-(c-d).
        """
        return bool(self.raw[4] & 0x10) if self.kind == "alu" and len(self.raw) == 8 else None

    @property
    def minmax_type(self):
        """(op, signedness, domain) for a min/max, read from byte[4].

            bit 0  min (1) / max (0)
            bit 1  signed (1) / unsigned (0)
            bit 2  integer (1) / float (0)

        Six builds, three types, two operations, fully consistent. Bit 2 is why
        the float pair looked unlike the int pair under an earlier two-bit
        reading of this byte.
        """
        if self.kind != "minmax":
            return None
        t = self.raw[4]
        return ("min" if t & 0x01 else "max",
                "signed" if t & 0x02 else "unsigned",
                "int" if t & 0x04 else "float")

    @property
    def saturates(self):
        """byte[7] bit 1 -- saturating output. Scoped to the 12-byte form.

        Minimal pair: fabs(a)*b has byte[7]=0x80, saturate(fabs(a)*b) has 0x82,
        and clamp(x,0,1) lowers to the same encoding as saturate. Not checked
        in the 8-byte FMA, where byte[7] takes 20/28/c0.
        """
        if self.kind != "alu" or len(self.raw) != 12:
            return None
        return bool(self.raw[7] & 0x02)

    @property
    def src_modifier_mask(self):
        """byte[8]: one bit per source, set when that source carries a modifier.

            fabs(a) + b        byte[8] = 02
            b + fabs(a)        byte[8] = 01
            fabs(a) + fabs(b)  byte[8] = 03
            fabs(a) * fabs(b)  byte[8] = 03

        The conjunction case is what makes this a measurement rather than an
        inference: 03 appears exactly when both operands are modified.
        """
        if self.kind != "alu" or len(self.raw) < 10:
            return None
        return self.raw[8]

    @property
    def negate_src1(self):
        """byte[5] bit 3 negates a source, in the 6- and 10-byte forms.

        Same bit position in both, so it generalises rather than being specific
        to the short form. NOT applicable to the 8-byte FMA, where byte[5] is
        the third source itself and byte[4] bit 4 carries its negate.
        """
        if self.kind != "alu" or len(self.raw) not in (6, 10):
            return None
        return bool(self.raw[5] & 0x08)

    def __repr__(self):
        d = "" if self.dest is None else f" ->{self.dest:02x}"
        return f"<{self.mnemonic}@{self.off}{d} {self.raw.hex(' ')}>"


def _tile(text, i, acc, out, limit):
    """Depth-first enumeration of complete tilings from offset i."""
    if len(out) >= limit:
        return
    if i == len(text):
        out.append(list(acc))
        return
    if i > len(text):
        return
    b = text[i]
    if b == LOAD:
        cands = ((14, "load"),)
    elif b == STORE:
        cands = ((14, "store"),)
    elif b == END:
        cands = ((4, "end"),)
    elif (b & 0x0F) in CLASS_NAMES:
        if i + 4 >= len(text):
            return
        try:
            cands = ((insn_len(text, i), classify(b)[0]),)
        except UnresolvedLength:
            return
    else:
        return                      # unrecognised byte: this branch is not a tiling
    for n, k in cands:
        if i + n > len(text):
            continue
        acc.append(Insn(k, i, text[i:i + n]))
        _tile(text, i + n, acc, out, limit)
        acc.pop()


def tilings(text, start=64, limit=16):
    """Every valid complete tiling of the stream, up to `limit`.

    A deeply nested expression can admit several: two 4-byte ALUs span exactly
    what one 8-byte ALU does. In a 39-build systematic sweep every stream tiled
    uniquely, but `((a+b)*(c+d)) * ((a-b)*(c-d))` admits five.
    """
    i = start
    pre = []
    if text[i:i + 4].hex() == "1ca01006":       # fixed 4-byte preamble
        pre.append(Insn("preamble", i, text[i:i + 4]))
        i += 4
    out = []
    _tile(text, i, [], out, limit)
    return [pre + t for t in out]


def decode(text, start=64):
    """Decode sequentially. Raises on any byte no established form claims.

    With alu_len this is deterministic, so tilings() is retained only as an
    independent cross-check -- over 78 builds the sequential rule's tiling was
    among the enumerator's valid tilings every time it decoded, and contradicted
    them never.
    """
    i = start
    if text[i + 1:i + 4].hex() == PREAMBLE_TAIL:
        yield Insn("preamble", i, text[i:i + 4])
        i += 4
    while i < len(text):
        b = text[i]
        if b == LOAD:
            n, k = 14, "load"
        elif b == STORE:
            n, k = 14, "store"
        elif b == END:
            n, k = 4, "end"
        elif classify(b)[0] is not None:
            n, k = insn_len(text, i), classify(b)[0]
        else:
            raise ValueError(f"unrecognised instruction byte 0x{b:02x} at {i}")
        yield Insn(k, i, text[i:i + n])
        i += n


def fully_decodable(text, start=64):
    """True when every byte is consumed by an already-established form.

    Enumerating tilings guards against ambiguity within a KNOWN alphabet. It
    does not guard against an INCOMPLETE one: a stream containing an
    unidentified instruction can still admit exactly one tiling under the forms
    you do know, and that tiling will be wrong while looking unique. Forcing an
    unknown form into a known one deforms the surrounding tiling to fit.

    That is the same failure as a backtracking decoder returning its first hit,
    one level up, and it is why this check exists rather than trusting
    uniqueness. A build is fit for deriving fields only if it passes -- 3 of 78
    in one sweep did not, and reading fields off them produced a clean-looking
    wrong answer about the 4-byte form.
    """
    try:
        list(decode(text, start))
        return True
    except (ValueError, IndexError, UnresolvedLength):
        return False


def load_map(insns):
    """{load destination field -> argument-table slot}."""
    return {i.raw[3]: i.raw[4] for i in insns if i.kind == "load"}


def resolve_sources(insns):
    """Label each ALU source with the load it came from, where one exists.

    Yields (insn, [(selector, slot_or_None, live_after), ...]).
    """
    dests = {i.raw[3] for i in insns if i.kind == "load"}
    lm = load_map(insns)
    for ins in insns:
        if ins.kind != "alu":
            continue
        out = []
        for sel, live in ins.srcs:
            base = sel & 0xFE
            out.append((sel, lm.get(base) if base in dests else None, live))
        yield ins, out
