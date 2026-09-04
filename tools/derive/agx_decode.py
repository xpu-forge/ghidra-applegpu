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
    alu[1]    source 0  ) on class 9 selector = src & 0x7e, bit 0 the
    alu[3]    source 1  ) OPERAND's own 32-bit tag -- see `src_widths`;
                          on class 0 selector = src & 0x7f, the field IS the
                          register and may be odd. bit 7 set when the operand
                          is live after this instruction (observed at f32only)
    alu[2]    & 0x07  opcode: 4 fadd, 5 fmul, 6 fma
              bit 3   source 0 is its last use
              bit 4   source 1 is its last use
              bit 5   result feeds another ALU rather than the store
    alu[4]    bits 0-1  length extensions
              bit 3   fma: absolute value of the third source
                      add/multiply: clamps source 0 to [0,1]
              bit 4   fma: negates the third source
                      add/multiply: clamps source 1 to [0,1]
              bit 7   fma: the third source is its last use
    alu[0]    (destination field << 3) | class -- the class is the LOW THREE
              bits, and bit 3 is the destination field's own low bit

Modifiers -- saturation, per-source negation, per-source absolute value -- sit
in a tail that begins after the last operand byte and comes in three sizes.
See `alu_tail` for the layout and the minimal pairs; the properties are
`saturates`, `src_negate`, `src_abs`, `negate_third` and `abs_third`.
Reading them at fixed byte offsets is what made them look like several
unrelated fields: an fma's tail starts two bytes later than an add's, because
its third source and that source's flags come first.

The destination rule is confirmed against two independent sources of truth --
the store's source field for a final ALU, and a consumer's source selector for
a chained one -- at 18/18 and 18/18 across both widths, covering destinations
00, 02, 03, 04, 05, 06, 08, 0a and 0c.

It replaces an earlier rule, (byte[0] >> 4) * 2, which is a float-only special
case: it agrees at f32 and collapses two distinct destinations onto one at f16,
where 0x10 and 0x18 are registers 2 and 3. Decoding the field requires the
class, because bit 0 is only a tag on class 9 -- and there it tags the OPERAND
rather than the instruction, so a class-9 instruction with a 16-bit operand
carries no tag on that field. See `src_widths` and `dest_width`.

In the 8-byte FMA, byte[5] is the third source and carries the RAW register
field with no bit-0 tag; byte[4] bit 4 negates it. An earlier note here read
byte[4] itself as a source, which is why 81 looked like a selector and 91 did
not -- 91 is 81 with the negate bit set. byte[7] varies over 20, 28 and c0 and
is not established.

A source selector equals the destination field of the load that produced it,
with bit 0 set when the operand is 32 bits and unchanged when it is 16. Either
way an operand is traceable back to a named variable without asking the
compiler to reallocate anything, which is what makes load correlation work --
and, run the other way, that same correlation is what established the tag:
517/517 class-9 source fields agree with their producing load's access width.

NOT established: what byte[0]'s low three bits mean beyond arithmetic. 0x2 is
a whole COMPARE family -- min/max, the divergent compare, and the two- to
four-operand compare-select -- discriminated by byte[2]'s low three bits and
carrying one condition field, so the byte[0] field is not purely a width tag;
and classes 0x7 and 0xf do not put their destination in byte[0] at all --
float floor(a) stores from register 0 where the rule predicts 4.

Class 2 is named "minmax" throughout for continuity with the tables and tests
that key on it, and the name is wrong: min/max is one member. See CLASS2_REL.
"""

LOAD, STORE, END = 0x67, 0xE7, 0x0E

# The image write, 16 bytes. Same low three bits as the buffer load and store,
# so like them it is matched on the whole byte. Length forced by exact tiling
# in three builds: `t.write(v, gid)` bodies of 56 and 140 bytes in which every
# other instruction's length is independently established.
IMAGE_WRITE = 0xD7

# Class 6 -- byte[0]'s low three bits are 6 -- also carries a two-byte
# alignment fill, `06 00`, BELOW the entry offset. Every one of the thirteen
# M4 binaries holds a small function in bytes 0..63 that ends with
# `0e 00 00 00` and is then padded with `06 00` up to offset 64: nine of them
# repeat it exactly 25 times, and 25 being ODD is what fixes the unit at two
# bytes rather than four. Reproduced from source: a kernel calling a
# __attribute__((noinline)) function emits the callee first, an end marker,
# and then 24 `06 00` before the kernel's own entry at the next 128-byte
# boundary.
#
# It is NOT wired into the dispatcher, deliberately. It never occurs at or
# after the entry offset in any of the thirteen, so nothing measures it there,
# and class6_len() below carries a six-byte in-stream form that begins with
# the same two bytes (`06 00 00 00 00 00`, an early `return` inside a loop).
# A two-byte form keyed on two bytes would split that one, and the in-stream
# evidence is the evidence the scoreboard can actually arbitrate. Recorded
# here because the fill itself is measured and the two claims are in genuine
# conflict.
#
# Also NOT instructions, on the same kind of evidence: 0x46 is byte[12] of the
# 14-byte load, and the 25 places it appears to lead an instruction are all
# exactly twelve bytes past a load's 0x67. It tracks the access width -- 0x42
# at 8 bits, 0x44 at 16, 0x46 at 32, 0x48 at 64, 0x40 at 96 and 128 -- and
# takes 0x66 instead when the load's byte[9] bit 2 is set, the address-select
# form the ternary shapes emit; the 14-byte store carries the same field at
# the same offset, reading 0x10/0x11/0x12 over the same widths. 0x38 and 0xf0
# are interior bytes likewise. No encoding is recorded for any of them; that
# is a measured negative, not a gap.

# The 14-byte memory class covers more than load and store. byte[1]'s low two
# bits select address space and atomicity, and they are also what carries the
# length:
#
#     byte[1] & 3 == 0   device load / store               14 bytes
#     byte[1] & 3 == 1   device atomic read-modify-write    14 bytes
#     byte[1] & 3 == 2   threadgroup load / store           14 bytes
#     byte[1] & 3 == 3   threadgroup atomic RMW             12 bytes
#
# byte[1]'s HIGH nibble is a one-hot scoreboard slot, not an operand: under
# register pressure it walks 1, 2, 4, 8 and then resets to 0 while byte[2]
# increments, which is a mask spilling into the next byte rather than a
# register climbing.
#
# The threadgroup atomic being 12 bytes is measured, not inferred: the whole
# body of `atomic_fetch_add_explicit(&t[li], v[id], relaxed)` on a
# `threadgroup atomic_uint*` is one load, one special-register read and this
# instruction, and the stream is 38 bytes -- 4 + 14 + 4 + 12 + 4.
#
# Threadgroup memory needs no opcode of its own: `threadgroup float tile[N]`
# is read and written by the same 0x67 and 0xe7 forms at the same 14 bytes as
# device memory, with byte[5] holding twice the register that carries the
# thread-varying index and a byte offset immediate in the top eleven bits of
# the little-endian halfword at byte[9].

# NO cache or coherency hint has been found on the load or the store, and that
# is a measurement rather than a gap. The same one-line kernel compiled through
# `const device float*`, `const constant float*` and `const device volatile
# float*` produces three byte-identical streams -- the whole body, not just the
# memory instruction. Whatever the hardware has, Metal does not expose a source
# spelling that moves a bit here, so there is nothing to derive from this
# compiler. Coherency IS expressed, but as a separate instruction: see
# BARRIER_NAMES, where each mem_flags argument selects a different barrier.
#
# Precise-versus-fast arithmetic is a measured negative of the same kind.
# `-ffast-math` changes nothing at all against the default -- Metal already
# compiles that way -- and `-fno-fast-math` changes the code GENERATED, not
# the encoding: `1.0f/a` goes from one 10-byte reciprocal to 96 bytes of
# open-coded refinement, and `sqrt(a)` from 14 bytes to 116. Between the two,
# no instruction that survives carries a distinguishing bit. `-ffp-contract=off`
# likewise splits `a*b + c` into a multiply and an add without marking either.
# So there is no precise/fast modifier to model; the difference lives in the
# instruction sequence.
MEM_ATOMIC = 0x01  # byte[1] & 3
MEM_THREADGROUP = 0x02

# Atomic operation, from a 4-bit field that sits at bit 1 of the 14-byte
# device form (byte[12..13] as a little-endian word, shifted right by 1) and
# at bit 6 of the 12-byte threadgroup form (byte[10..11] >> 6). Both then read
# 0x130 | op, which is what identifies the two as the same field at two
# offsets rather than two unrelated tables.
#
# Every entry is the Metal builtin that produced it, one shader per row, with
# the operation the only thing that changed. add/sub/and/or/xor are identical
# for atomic_int and atomic_uint; min and max are not, and that is the only
# place signedness shows -- 4/5 signed against 12/13 unsigned. Operation 3 is
# `atomic_fetch_add_explicit` on a `device atomic<float>*`; float min, max and
# the bitwise operations are not expressible in Metal, so 7, 8, 9 and 0xa are
# unclaimed rather than assigned.
ATOMIC_OP = {
    0x0: "add",
    0x1: "and",
    0x2: "cmpxchg",
    0x3: "add.f32",
    0x4: "max.s32",
    0x5: "min.s32",
    0x6: "or",
    0xB: "sub",
    0xC: "max.u32",
    0xD: "min.u32",
    0xE: "xchg",
    0xF: "xor",
}

# The 4-byte preamble is `?? a0 10 06`, matched on the tail. Its first byte
# varies -- 0x1c, 0x0c and 0x2c are all observed -- and enumerating the values
# seen has now failed twice: matching the whole word as "1ca01006" made every
# half build fail at offset 64, and allowing only 0x1c and 0x0c then failed
# every `(a < b) ? c : d`, again at offset 64, before anything interesting was
# reached. The first byte looks like it carries the same destination-and-class
# packing as an instruction, so enumerating it is the wrong shape of rule.
PREAMBLE_TAIL = "a01006"


def _is_preamble(text, i):
    """Whether offset i holds the entry special-register read.

    byte[2] is 0x10 with the destination's top two bits above it (see
    Insn.reg_ext), so matching the tail byte for byte matched only the shaders
    whose entry read lands below register 32. It reads 0x50, 0x90 and 0xd0 in
    higher-pressure builds, and the decoder then stalled on the very first
    instruction of the stream.
    """
    return (
        i + 4 <= len(text)
        and text[i + 1] == 0xA0
        and (text[i + 2] & 0x3F) == 0x10
        and text[i + 3] == 0x06
    )


PREAMBLE_FIRST = (0x1C, 0x0C, 0x2C)  # observed; not exhaustive

# byte[0] = (destination << 4) | class. The low nibble is the instruction
# class; the high nibble, doubled, is the destination register -- and that
# holds across classes, not just arithmetic.
#
# An earlier model treated 0x02 as an opcode identifying a "min/max class".
# It is class 2 with destination 0; 0x12 is the same instruction writing
# destination 2. Confirmed against the store's source field, which is
# independent of anything in the ALU encoding.
CLASS_ARITH = 0x9  # 32-bit float arithmetic
CLASS_ARITH_HALF = 0x0  # the SAME operations at half precision
# Class 2 is a compare family, not a min/max opcode: min/max is its two-source
# member and the compare-select forms above eight bytes are the rest of it. The
# identifier is kept because the tables, the corpus harness and the tests all
# key on the string "minmax"; CLASS2_REL is where the family is described.
CLASS_MINMAX = 0x2
CLASS_UNARY = 0xB
CLASS_CVT = 0x7  # integer-to-float conversion
CLASS_MATH = 0xF  # floor / ceil / trunc / rint / exp2 / log2 / rsqrt
CLASS_NAMES = {
    CLASS_ARITH: "alu",
    CLASS_ARITH_HALF: "alu",
    CLASS_MINMAX: "minmax",
    CLASS_UNARY: "unary",
    CLASS_CVT: "cvt",
    CLASS_MATH: "math",
}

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
CLASS3 = {0x0: "alu", 0x1: "alu", 0x2: "minmax", 0x3: "unary", 0x5: "tex", 0x7: "math"}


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
# established; class 0x2 covers both int and float, distinguished inside the
# condition byte, so the nibble is not purely width either.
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
    # The class-2 address select, byte[2]=0x07, is ten bytes in every one of
    # the 18 corpus instances and in FORM_LEN's own entry for it. byte[4]=0x83
    # sets both extension bits, so the generic rule sizes it 12 and lands two
    # bytes into the next instruction; the exact-byte[4] table is where that
    # collision is meant to be resolved.
    (0x02, 0x07, 0x83): 10,
    (0x02, 0x0F, 0x83): 10,
    (0x02, 0x0F, 0x86): 10,
    (0x02, 0x0F, 0x87): 10,
    (0x02, 0x2F, 0x80): 8,
    # The four-operand compare-select, ten bytes. FORM_LEN's coarse byte[4]
    # key masks with 0xa0, which collapses 0x81, 0x82 and 0x86 onto 0x80 and
    # sizes all three at eight -- and 0x81 IS eight, so the entry is right for
    # the case that established it and wrong for these.
    #
    # byte[9] is inside the instruction, and the minimal pair shows it
    # directly rather than by tiling. `a < b ? c : d` and `a < b ? d : c`,
    # identical but for which arm is returned, compile to
    #     02 01 1f 03 82 04 03 c0 80 06
    #     02 01 1f 03 82 06 03 c0 80 04
    # at float and to the same exchange at half with byte[2] = 0x1d. byte[5]
    # and byte[9] swap with the arms; a byte belonging to the next instruction
    # cannot do that. The bodies also tile exactly at ten and stall two bytes
    # short of the store at eight.
    (0x02, 0x1D, 0x82): 10,
    (0x02, 0x1D, 0x86): 10,
    (0x02, 0x1F, 0x82): 10,
    (0x02, 0x1F, 0x86): 10,
}

FORM_LEN = {
    (0x02, 0x09, 0xA0): 10,  # half sign(a[idx] + b[idx])
    (0x02, 0x0B, 0x80): 10,  # float copysign(a[idx], b[idx])
    (0x02, 0x0C, 0x00): 6,  # half fract(a[idx] + b[idx])
    (0x02, 0x0F, 0x80): 8,  # int abs(a[idx])
    (0x02, 0x19, 0x20): 10,  # half a[idx] > b[idx] ? (half)1.0 : (half)0.0
    (0x02, 0x1B, 0x20): 10,  # float a[idx] > b[idx] ? 1.0 : 0.0
    (0x02, 0x1C, 0x00): 6,  # half min(a[idx], b[idx])
    (0x02, 0x1D, 0x20): 14,  # int a[idx] > b[idx] ? 1 : 0
    (0x02, 0x1D, 0x80): 8,  # half select(a[idx], b[idx], a[idx] > c[idx])
    (0x02, 0x1E, 0x00): 6,  # float min(a[idx], b[idx])
    (0x02, 0x1F, 0x00): 12,  # int (a[idx] * b[idx]) - (c[idx] * d[idx])
    (0x02, 0x1F, 0x80): 8,  # float select(a[idx], b[idx], a[idx] > c[idx])
    (
        0x02,
        0x9F,
        0x00,
    ): 12,  # corrected: at 14 the decoder walked into the next instruction
    (0x03, 0x0E, 0x00): 10,  # float fabs(a[idx])
    (0x03, 0x0F, 0x00): 10,  # float -fabs(a[idx])
    (0x03, 0x1E, 0x00): 10,  # int a[idx] ^ b[idx]
    (0x03, 0x1F, 0x00): 10,  # int a[idx] & b[idx]
    # Established by dataflow rather than from a single-instruction body or a
    # tail: these occur only mid-stream, and the length is the one under which
    # every operand names a register something earlier wrote and the final
    # destination is what the store reads. See infer.py.
    (0x02, 0x07, 0x20): 10,  # int (a < b) ? c : d
    (0x02, 0x1F, 0x20): 10,  # int (a < b) ? c : d -- see note on load counts
    (0x02, 0x21, 0x20): 10,  # float (a*b) + sign(c+d)
    # (0x02, 0x29, 0xA0) is NOT here, and the omission is the point. The key
    # masks byte[4] with 0xA0, which discards the two extension bits that
    # carry the length -- so one entry had to serve byte[4] = 0xa1 and 0xa2
    # alike, and it was measured on the 0xa1 witness at 8. The 0xa2 witnesses
    # are 10, and the class-2 extension fallback below returns exactly that
    # for each:
    #
    #   float sign(a[idx])     `02 01 29 81 a2 b0 03 02 80 04`   b4 bit 1, 10
    #   float (a*b)+sign(c+d)  `42 07 29 81 a1 b0 03 02`         b4 bit 0,  8
    #
    # At 8 the 0xa2 bodies leave two bytes that open a class-0 form in a
    # FLOAT shader -- `80 04 09 00 1c 81 00 02`, byte[2] = 0x09, which is no
    # arithmetic opcode -- writing register 16, which nothing stores. At 10
    # the remainder is `09 00 1c 81 00 02`, an ordinary six-byte fadd writing
    # exactly the register the store reads, and byte[9] of the class-2 form
    # names the other comparison's destination: 0x04 here, 0x03 in
    # `half sign(a[idx])`, 0x05 in `half (a*b) + sign(c+d)`.
    #
    # byte[2] 0x29 is 0x09 with the feeds-ALU bit set, and 0x09 -- the same
    # form ending a body rather than feeding one -- is pinned at 10 just
    # above. An entry fitted by the dataflow search does not outrank that.
    (0x03, 0x20, 0x20): 8,  # float (a < b) ? c : d
    (0x03, 0x9F, 0x00): 12,  # float float(int(a) + 1)
    # Solved by trying each candidate length and keeping the one under which
    # the whole stream becomes dataflow-consistent, not merely tileable.
    (0x02, 0x2C, 0x00): 6,
    (0x02, 0x24, 0x00): 16,
    (0x02, 0x26, 0x00): 6,
    (0x03, 0x3A, 0x00): 14,
    (0x03, 0x3B, 0x00): 14,
    (0x03, 0x3C, 0x00): 14,
    (0x03, 0x39, 0x20): 8,
    (0x01, 0x3B, 0x20): 4,
    (0x02, 0x21, 0x00): 10,
    # Solved by a greedy search that maximises how far the decoder gets
    # before giving up -- a gradient where whole-stream tiling gives none,
    # because these streams are each blocked by three or more unknown
    # forms. Weaker evidence than the entries above, which were fixed by
    # a single stream becoming dataflow-consistent; kept because they
    # cost nothing in operand validity (checked) and unblock the rest.
    (0x03, 0x23, 0x00): 4,
    (0x03, 0x23, 0x80): 4,
    (0x02, 0x0F, 0x20): 10,
    (0x02, 0x27, 0x80): 10,
    (0x02, 0x5B, 0x20): 12,
    (0x02, 0xAF, 0x00): 12,
    (0x03, 0x27, 0x00): 10,
    (0x03, 0x3A, 0x80): 14,
    (0x03, 0x3B, 0x80): 14,
    (0x03, 0x3C, 0x80): 14,
    # Added from the widened corpus; same method, more witnesses.
    (0x02, 0x3E, 0x00): 6,  # float min(max(a,b), c) -- 4 streams, by dataflow
    (0x03, 0x3E, 0x00): 10,  # int (a ^ b) ^ c   -- 0x1e with the feeds-ALU bit
    (0x03, 0x3F, 0x00): 10,  # int (a & b) & c   -- 0x1f with the feeds-ALU bit
    (0x03, 0x2F, 0x00): 10,  # int a << (b & 7) -- at 10 the rest of the body is
    # exactly one class-7 form; at any other length it
    # does not tile
    (0x02, 0x3C, 0x00): 6,  # two 6-byte min/max, not one 12-byte form
    (0x03, 0xA7, 0x00): 10,
    # Emitted immediately before every atomic read-modify-write whose result
    # is used, and before some that discard it. Established by exact
    # accounting: in `n` chained `atomic_fetch_add` calls whose results are
    # summed, every other instruction in the stream has an independently
    # established length, and only 10 here makes the total land on the end
    # marker -- checked for n = 2, 3, 4 and 5, at 134, 200, 266 and 332 bytes.
    (0x03, 0x06, 0x20): 10,
    # The out-of-range fixup an unrolled shuffle_down reduction emits, as
    # `33 06 06 9f 1a 2a 00 00 00 00`. At 6 the next byte is 0x00 with
    # byte[2]=0x00 and at 8 it is 0x00 with byte[2]=0xc7; neither is a form,
    # so 10 is the only length under which the stream continues -- and at 10
    # the instruction that follows is the shuffle, whose length is
    # established independently.
    (0x03, 0x06, 0x00): 10,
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
# What the class-7 placeholder mnemonic does NOT tell you.
#
# `mnemonic` renders an unnamed class-7 form as `math?b1=..,b6=..`, and it is
# worth recording that those two bytes are NOT the operation selector -- naming
# by them would be wrong for most forms. Measured by single-instruction bodies,
# one key covers several distinct operations:
#
#   math?b1=0x01,b6=0x00   int -a,  int a+b,  int a<<3,  uint a+b
#   math?b1=0x01,b6=0x10   int a-b, addsat,   subsat,    uint a-b, uint addsat
#   math?b1=0x00,b6=0xac   half floor, half ceil
#   math?b1=0x02,b6=0xac   half exp2,  half log2
#
# What DOES separate them, each from a pair of single-instruction bodies
# identical but for the bytes named:
#
#   byte[0] bit 7   selects one of a PAIR of operations, and on the cleanest
#                   pairs it is the ONLY difference: exp2/log2 at half and at
#                   float, addsat/subsat at int and at uint -- 4 of 7 pairs
#                   tested differ in nothing else. `a+b`/`a-b` also moves the
#                   operand bytes, consistent with subtraction negating a
#                   source rather than being a separate opcode.
#   byte[8]         the rounding mode within the rounding family: floor 0x02,
#                   ceil 0x04. This is ROUND_MODE, and the pair confirms it.
#   byte[7], byte[9]  carry the operation for the add/shift/saturate group:
#                   a+b is `a8 17 05`, a<<3 is `c8 14 14`, addsat is
#                   `e8 17 0f`, all sharing byte[1] and byte[6].
#   byte[10]        signedness on the widening multiply: int mulhi is 0x1e
#                   against uint 0x0a, otherwise byte-identical. The low-half
#                   multiply is signedness-agnostic -- int a*b and uint a*b are
#                   byte-for-byte the same instruction.
#
# Six keys LOOKED unambiguous over the probes run at the time. A wider sweep
# -- 114 single-instruction bodies over four scalar types -- has since refuted
# two of them outright, and the list is kept here as a record of how thin
# "unambiguous over the probes run so far" is as a warrant:
#
#   (b1=0x00,b6=0x0c)  NOT uint a>>3 alone. `extract_bits(a,3,5)` lands on the
#                      same key: a7 00 56 00 02 00 0c 00 f0 11 51 00 against
#                      the shift's a7 00 56 00 02 00 0c 00 f0 11 01 00. Naming
#                      it a shift would have named every extract wrong.
#   (b1=0x07,b2=0x56)  NOT one operation. `float(as_type<int>(a))` is
#                      a7 07 56 00 02 00 ac 60 and the uint form is
#                      a7 07 56 00 02 00 ac 20 -- these are the signed and
#                      unsigned integer-to-float conversions and byte[7]
#                      separates them.
#   (b1=0x01,b6=0xac)  CONFIRMED, and now named: it is half rsqrt, and
#                      MATH_UNARY_WIDTH carries the derivation.
#   the remaining three are neither confirmed nor refuted.
#
# byte[6] IS OFTEN AN OPERAND, which is the root of all of this: it holds
# slot@50, so a placeholder key that prints it is printing a register number
# on every form where that slot is live. The largest such cluster in the real
# binaries makes the point. Nine instructions render as
# `math?b1=0x00,b6=0x08`, which invites the reading "b6=0x08 selects mulhi" --
# and it is wrong. Over SINGLE-INSTRUCTION bodies the multiply family is
# selected by byte[8], not byte[6]:
#
#   byte[8] 0xd0   mul, madd, msub      (the low multiply, with an addend)
#   byte[8] 0xe0   mulhi                (the widening multiply, both signs)
#   byte[8] 0xf0   extract_bits
#
# and byte[8] holds across reallocation while byte[5] and byte[6] move: `a*b`
# and `(a+b)*(c+d)` are both 0xd0 with different slots, `mulhi(a,b)` and
# `mulhi(a+b,c+d)` both 0xe0. All nine real instructions carry byte[8] 0xd0
# (one carries 0x50), so they are low multiplies whose byte[6] happens to hold
# the operand 0x08 -- exactly what the note beside MATH_SELECTOR_B6 already
# says that value is.
#
# Measuring this over whole shaders instead of single-instruction bodies gives
# the opposite answer and is a trap worth naming: `a/7` lowers to a widening
# multiply, so a division shader CONTAINS a mulhi and scores as reaching
# byte[8] 0xe0. Ten operations appeared to reach it that way. Only a body that
# IS one instruction identifies an operation.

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
    # `uint x; for (i=0;i<8;++i) x = (x << 1) ^ (x >> 31);` unrolls to eight
    # copies of `27 01 5? 00 03 00 7c 00 f0 15 09 00` filling the 96 bytes
    # between the load and the store: 96 / 8 = 12.
    (0x20, 0x1): 12,
    (0x20, 0x5): 8,
    (0x20, 0x7): 10,
    (0x28, 0x0): 10,
    (0x28, 0x1): 10,
    (0x28, 0x2): 10,
    (0x28, 0x3): 10,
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
    (0x07, 0x03, 0xAC): 10,
}

MATH_LEN = {
    (0x00, 0x00): 12,  # int a[idx] * b[idx]
    (0x00, 0x0C): 12,  # uint a[idx] >> 3
    (0x00, 0x10): 10,  # float/half 1.0/a -- PINNED by a single-instruction body,
    (0x00, 0xAC): 10,  # half floor(a[idx])
    (0x00, 0xB0): 10,  # float floor(a[idx])
    (0x01, 0x00): 10,  # int a[idx] + b[idx]
    (0x01, 0x0C): 10,  # int a[idx] >> 3
    (0x01, 0x10): 10,  # int a[idx] - b[idx]
    (0x01, 0x1C): 10,  # int a[idx] - 7
    (0x01, 0xAC): 10,  # half rsqrt(a[idx])
    (0x01, 0xB0): 10,  # float rsqrt(a[idx])
    (0x02, 0xAC): 10,  # half exp2(a[idx])
    (0x02, 0xB0): 10,  # float exp2(a[idx])
    (0x04, 0x08): 12,  # half pow(a[idx], b[idx])
    (0x04, 0x20): 12,  # float pow(a[idx], b[idx])
    (0x05, 0x5C): 8,  # int popcount(a[idx])
    (0x07, 0xAC): 8,  # int(float(a)) -- a7 07 56 00 02 00 ac 60
    (0x10, 0x10): 12,  # int (a*b)*c -- second multiply, established by dataflow
    (0x10, 0x20): 12,  # int ((a+b)*c)*d -- 6 streams, by dataflow
    (0x00, 0x18): 12,  # int (a*b)-(c*d): at 10 the decoder lands two bytes early
    (0x41, 0x00): 10,
    (0x41, 0x30): 10,  # exposed once the 4-byte class-3 form was read correctly
    (0x41, 0x38): 10,  # same family: 0x41 with 0x00/0x10/0x20 are all 10
    (0x81, 0x20): 10,  # shift chain under pressure
    (0x81, 0x10): 10,  # int ((a+b)+e) + sum -- by whole-stream consistency
    # Solved by a greedy search that maximises how far the decoder gets
    # before giving up -- a gradient where whole-stream tiling gives none,
    # because these streams are each blocked by three or more unknown
    # forms. Weaker evidence than the entries above, which were fixed by
    # a single stream becoming dataflow-consistent; kept because they
    # cost nothing in operand validity (checked) and unblock the rest.
    (0x05, 0x4E): 8,
    (0x10, 0x18): 12,
    (0x20, 0x28): 10,
    (0x40, 0x00): 12,
    (0x41, 0x10): 10,
    (0x41, 0x20): 10,
    (0x41, 0x28): 10,
    (0x80, 0x18): 12,
    (0x81, 0x00): 10,
    (0x81, 0x18): 10,
    (0x00, 0x20): 12,  # int (a + (b*c)) + d -- at 12 the rest of the body is
    # one class-7 form then the store; at 10 the decoder
    # lands inside the store
    (0x20, 0x10): 12,  # int ((a+b)*c)*d -- 6 streams, by dataflow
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
    # Four-byte forms reached only by code the corpus does not contain:
    #
    #   0x00  `a0 00 00 00` in a `continue`, `00 00 00 01` in Apple's prefix
    #         scan
    #   0x01  `f0 10 01 01` in bitwise_ops, `00 00 01 00` in math_intensive
    #   0x28  `39 08 28 85` in math_intensive, four bytes ahead of
    #         `a9 b1 24 8b 82 08 00 00 02 00`, an ordinary fadd the extension
    #         rule already sizes at ten
    #   0x29  `09 01 29 85` in branch_heavy, four bytes ahead of
    #         `02 05 0f 81 80 04 02 02`, whose length FORM_LEN already carries
    #   0x60  `00 00 60 00` in Apple's tiled matmul, four bytes ahead of a move
    #         and then the store
    #
    # Each is fixed by the instruction that FOLLOWS it having an established
    # length -- no other candidate length lands on a boundary at all -- which
    # is stream framing, not a single-instruction body, and is recorded at that
    # strength. None of the five occurs anywhere in the 534-shader corpus:
    # byte[2] & 7 is 0 or 1 in every case, outside the opcode gate, so the
    # ordinary rule raises on them today and these cannot displace a measured
    # length.
    0x00: 4,
    0x01: 4,
    0x28: 4,
    0x29: 4,
    0x60: 4,
    # `19 2d 7a 25` in tiled_matmul. 0x7a is 0x3a -- an established 4-byte
    # form -- with bit 6 set; bit 6 is not length-bearing here. Recorded as a
    # single byte[2] value rather than by widening the 0xdc mask, because 0x59
    # is in the range that would open and is measured at 14.
    0x7A: 4,
    0x20: 4,  # float (a < b) ? c : d          -- f16 class
    0x59: 14,  # float ((a*b)*e) under pressure -- by dataflow
    # Greedy search scored on CONSISTENCY first, then decoder progress.
    0x09: 8,
    0x10: 10,
    0x12: 16,
    0x17: 4,
    0x1A: 16,
    0x21: 4,
    0x31: 4,
    0x2B: 12,
    0x30: 14,
    0x69: 10,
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

# Class-7/0xf source slots are not all registers. The second byte from the END
# carries one bit per slot saying whether that slot names a register or holds a
# LITERAL: bit 1 for slot@41, bit 3 for slot@50, bit 5 for slot@59. Set means
# register.
#
# Established by sweeping a compiler CONSTANT, which is what separates this
# from the weak "names something written" test. For `out[idx] = a[idx] + K`
# over K = 0..127 the instruction is `9f 01 56 00 02 <2K> 00 88 15 04` -- one
# byte moves and it is exactly 2K, so slot@41 IS K -- and byte[8] reads 0x15
# there, bit 1 clear. Change nothing but the operand, `a[idx] + b[idx]`, and
# the same slot reads a register with byte[8] = 0x17, bit 1 set. Across 26
# shapes at two integer types, 23 instructions whose slot@41 tracked 2K at
# every point of a nine-value sweep have the bit clear and 38 instructions from
# shapes containing no literal at all have it set: 61/61, no overlap.
#
# The twelve-byte form puts the same three bits in byte[10], and slot@59 is
# where an `a*b + K` third operand lands: `9f 00 56 00 02 08 00 <b7> d0 26 0a`
# with (byte[7] >> 3) | ((byte[8] & 3) << 5) equal to K for K = 3..63, byte[10]
# = 0x0a, bit 5 clear; the same shader with `+ c[idx]` gives byte[10] = 0x2a,
# bit 5 set, and the slot names c's load destination. `a*b*K + c` puts K in
# slot@50 with byte[10] bit 3 clear, and `a*K + b + c` likewise.
#
# Corroborated at scale on the compile cache and the thirteen binaries -- 20469
# ten-byte and 3003 twelve-byte observations. Ten-byte slot@41: the bit set is
# 99.1% "names a written register" over 7062 instances, clear is 25.6% over
# 13407, which is what an immediate aliasing a low register number scores.
# Twelve-byte slot@41: 85.2% against 15.4%; slot@50: 75.5% against 4.7%.
#
# The ten-byte form's slot@50 is NOT covered. Bit 3 is set twice in 20469
# ten-byte instructions while that slot names a written register 62.9% of the
# time, so whatever marks it there is a different bit and is not established.
# Reading bit 3 anyway would declare almost every ten-byte second operand a
# literal, which the corpus contradicts.
MATH_SLOT_MODE_LEN = (10, 12)


def math_tail_is_alu(raw):
    """Whether a class-7/0xf form carries the ordinary ALU tail.

    The last bytes of this class do not have one layout. The rounding and
    transcendental family puts its OPERATION where the ten-byte ALU tail puts
    the slot modes -- `ROUND_MODE` indexes byte[8] -- and the shift family and
    the division tail have tails of their own again. Reading the mode nibble on
    those cost 25 self-compiled builds their consistency: `ceil`, `rint`,
    `trunc`, `rsqrt`, `exp2`, `log2` and `pow` at both widths each dropped
    their only operand, and the intermediate the following instruction
    consumes then looked read by nothing.

    So the nibble is read only where the tail is the shape it was derived on.
    Ten bytes: byte[8] in 0x10..0x17, which is what every one of the 61
    labelled probe instructions carries and what none of the round forms
    (0x00, 0x02, 0x04, 0x06) or the shift forms (0xf0) do. Twelve bytes:
    byte[11] zero and byte[10] with neither bit 0 nor bit 6, which excludes
    the shift tail (byte[10] = 0x05) and the division tail (byte[10] = 0x40,
    byte[11] = 0x12) and admits every twelve-byte form the sweep produced.
    """
    if len(raw) == 10:
        return raw[8] & 0xF8 == 0x10
    if len(raw) == 12:
        return raw[11] == 0 and not (raw[10] & 0x41)
    return False


def math_slot_is_reg(raw, k):
    """Whether class-7/0xf source slot k names a register rather than a literal.

    True where the form is not one this rule has been established for, so a
    slot outside its scope is reported exactly as before.
    """
    n = len(raw)
    if n not in MATH_SLOT_MODE_LEN:
        return True
    if n == 10 and k != 0:
        return True
    if not math_tail_is_alu(raw):
        return True
    return bool((raw[-2] >> (1 + 2 * k)) & 1)


def math_slot_imm(raw, k):
    """The literal in class-7/0xf slot k, or None if that slot is a register."""
    if math_slot_is_reg(raw, k):
        return None
    if k == 0:
        return (raw[5] >> 1) | ((raw[6] & 1) << 7)
    if k == 1:
        return (raw[6] >> 2) | ((raw[7] & 1) << 6)
    return (raw[7] >> 3) | ((raw[8] & 3) << 5)


# How many consecutive registers one memory instruction moves. byte[8] carries
# a three-bit code -- at bits 1..3 on the device forms and bits 3..5 on the
# threadgroup ones -- and it is a COUNT, not a mask: 0 is one register, 4 is
# two, 6 is three and 3 is four.
#
# Compiled one build per entry: `{ty} v = a[idx]` summed component by component
# so nothing is dead, at float/int/uint (32 bit) and half/short (16 bit), in
# both address spaces, one to four components -- sixteen builds, and the code
# is the same in every one at both widths and in both spaces once read at the
# right offset. Apple's tiled matmul is the witness on real code: two of its
# ten threadgroup loads read byte[8] = 0x5c and the other eight read 0x44, and
# the three registers after each of those two destinations are exactly the six
# operands that stream reads and nothing appeared to write.
MEM_COUNT_CODE = {0: 1, 4: 2, 6: 3, 3: 4}


# Class-2 byte[2] values whose byte[9] holds a register rather than a buffer
# pointer, measured on whether it names something written. Re-measured over the
# whole corpus once the division streams tiled: 0x09, 0x0f, 0x1b, 0x1d, 0x24,
# 0x25, 0x27, 0x2f, 0x35 and 0x3d are 100%, against 22% for 0x07, 0% for 0x1f,
# 0x19, 0x29 and 0x2d, and 60% for 0x21. Taking it on every byte[2] value costs
# 36 wrong operands; scoped this way it costs none.
CLASS2_ADDR_SELECT = frozenset((0x07, 0x1F))

# ---------------------------------------------------------------- class 2
# The class-2 CONDITION byte. It sits at byte[4] on the six-byte forms and at
# byte[6] on everything longer -- the same offsets `srcs` already reads the
# operands' low bits from, and the reason it is one field and not two is that
# the six- and ten-byte forms of the SAME comparison carry the same value
# there.
#
# Only bits 0..2 are the condition. Bits 3 and 4 are the low bits of source 0
# and source 1, established independently in `srcs` by sweeping a compiler
# constant; bits 5..7 are not established and are deliberately not read.
#
# Reading bits 3 and 4 as part of the operation is what an earlier version did
# by taking the whole byte, and it is refutable directly: `half min(a,b)`
# compiles to `12 02 3c 02 11 c0` when the allocator puts the second operand in
# register 3 and to `1a 06 3c 04 01 c0` -- same shader shape, one more live
# value -- when it puts it in register 4. Same operation, byte moves from 0x11
# to 0x01. It is the register's parity, not a type tag.
#
#     bit 0   the LESS side (min, lt) when set; the GREATER side (max, gt)
#     bits 2:1  domain -- 0 float min/max, 1 float ordered compare,
#               2 unsigned integer, 3 signed integer
#
# Derived by sweeping the comparison operator with every operand byte held
# fixed. For `a OP b ? c : d` at float the whole instruction is constant except
# this byte and byte[4] bit 2: `<` gives 0x03, `>` 0x02, `==` 0x00, and `<=`
# and `>=` repeat `<` and `>` with byte[4] bit 2 set. At int the same sweep
# gives 0x07 and 0x06, at uint 0x05 and 0x04, at half 0x13 and 0x12 -- the last
# being 0x03 and 0x02 with source 1's parity bit, not a width tag.
#
# The float pair 0x00/0x01 against 0x02/0x03 is the one place the domain field
# is doing real work at a single width: `min(a,b)` and `a < b ? a : b` compile
# to the SAME six bytes with 0x01, while `a < b ? c : d` -- four distinct live
# values, which cannot fold to a min -- carries 0x03. So the hardware does not
# realise min/max as a plain compare-select: the two are separate points of one
# condition field, sharing a code only on the integer domains, where
# `min(a,b)` and `a < b ? c : d` both read 0x07.
CLASS2_REL = {
    0x0: "fmax",
    0x1: "fmin",
    0x2: "fgt",
    0x3: "flt",
    0x4: "ugt",
    0x5: "ult",
    0x6: "sgt",
    0x7: "slt",
}

# The same eight codes named as the two-source min/max the short form computes.
# These are the names the six-byte form has always reported and they are what
# the end-to-end test pins; only the offset the byte is read from has changed.
CLASS2_MINMAX_NAME = {
    0x0: "fmax",
    0x1: "fmin",
    0x2: "fmax?",
    0x3: "fmin?",
    0x4: "max.u",
    0x5: "min.u",
    0x6: "max.s",
    0x7: "min.s",
}

# byte[2]'s low three bits select the form, and that is what decides whether
# the condition names a min/max, a divergent compare or a select:
#
#     4, 6   the two-source min/max -- six bytes, byte[4] is the condition
#     2      the divergent compare feeding a mask push -- six bytes
#     other  compare-select, eight bytes and up
#
# 4 and 6 are the values the min/max builtins compile to at both widths
# (0x1c/0x1e, 0x2c/0x2e, 0x3c/0x3e); 2 is the value the file's own length rule
# already singles out for the branching compare.
CLASS2_MINMAX_B2LOW = frozenset((4, 6))
CLASS2_CMP_B2LOW = 2

# byte[2] values where bit 1 is established as the operand width -- 1 is 32
# bit, 0 is 16. Each is a measured PAIR: the same Metal shape compiled at
# `float` and at `half` (or `uint` and `ushort`) differs in exactly this bit.
# It is deliberately a set and not a bit test, because the same bit on the
# other byte[2] values has no such pair behind it -- `long` selects carry
# byte[2] 0x25 and 0x07 with 32-bit halves, which a bare bit test would
# report as 16.
CLASS2_WIDTH_B2 = frozenset((0x1C, 0x1D, 0x1E, 0x1F, 0x2C, 0x2E, 0x3C, 0x3E))

CLASS2_BYTE9_SRC = frozenset(
    (0x09, 0x0B, 0x0F, 0x1B, 0x1D, 0x24, 0x25, 0x27, 0x2D, 0x2F, 0x35, 0x3D, 0x9F)
    + (0x29,)
)

# 0x0b and 0x2d were added on the same measurement, re-run over the whole
# corpus: byte[9] with bit 7 clear names a register something wrote 9/9 and
# 3/3, against 22% for 0x07 and 7% for 0x1f -- the same stark split the
# original ten showed. It is not only an aggregate: in conv2d the two clamp
# registers 0x11 and 0x10 are written by a pair of class-2 forms and read by
# NOTHING else the decoder can see, and byte[9] of the next two instructions is
# exactly 0x11 and 0x10, tracking the producer as the taps alternate between
# the 0x11/0x10 pair and the 0x0f/0x0e pair.
#
# 0x29 joins its own twin, and it is written as a separate term above so that
# the measurement behind it stays separate too. It is 0x09 with the feeds-ALU
# bit, exactly as 0x2f stands to 0x0f, and it only became reachable when the
# ten-byte reading of the form was corrected -- at eight bytes there is no
# byte[9] to read. Three witnesses, carried by the differential and not the
# aggregate: in `float sign(a)`, `float sign(a + b)` and
# `half (a*b) + sign(c+d)` the form is the SECOND of a comparison pair, and
# byte[9] is 0x04, 0x04 and 0x05 -- in each case the destination of the
# comparison immediately before it, which nothing else in the stream reads.
# The fourth witness at ten bytes or more, `half fmod`, carries byte[9] = 0x80,
# which the bit-7 immediate guard already excludes.
#
# 0x23 and 0x2b are NOT added, and the reason is worth recording. They measure
# 5/5 and 3/3 -- but only if the entry special-register read counts as a
# writer. Without it they are 4/5 and 2/3, and the miss in each is byte[9] =
# 0x00 naming register 0, which the preamble does write. That is the same
# accounting question the memory-address field turned on, and with three and
# five witnesses there is nothing else to separate a real field from a zero
# byte. Left out until a stream distinguishes them.

# Class-3 byte[2] values that carry a SECOND source in byte[3]. The rest --
# fabs, negate, and the variable shift -- carry one, and reading byte[3] as an
# operand there names registers nothing wrote. Consulted directly only for the
# 4-byte members, which have no byte[5]; the 10-byte members are reached
# through CLASS3_TWO_SRC_ID below, because this set is keyed on a byte that
# carries two different things at once.
CLASS3_TWO_SRC = frozenset((0x1E, 0x1F, 0x3A, 0x3B, 0x3C, 0x3E, 0x3F))

# byte[2] bits 3 and 4 are the two sources' LAST-USE flags, not part of the
# form's identity -- the same reading already established for the arithmetic
# class, now measured directly on class 3. Holding the operation, the types and
# the register allocation fixed and changing only whether an operand is read
# again afterwards moves exactly these two bits:
#
#     int a^b, neither operand used again      0b 05 1e 01 02 08 00 80 00 00
#     ... a stored alongside the result        2b 05 0e 01 02 08 00 80 00 00
#     ... b stored alongside the result        2b 01 16 05 02 08 00 80 00 00
#     ... both stored alongside the result     3b 01 06 05 02 08 00 80 00 00
#
# byte[1] is source 0 and byte[3] source 1 throughout; in the third and fourth
# builds the allocator swapped which register holds which value, and the flag
# followed the OPERAND SLOT, not the value -- bit 3 is clear exactly when the
# register named by byte[1] is read again, bit 4 exactly when byte[3]'s is.
# The same 4-way sweep over twelve two-source logic operations at int -- and,
# or, xor, nand, nor, xnor, and every orientation of andnot and of xor with a
# complemented input, 48 builds -- moves the same two bits and nothing else, as
# does and/or/xor at uint, short and ushort (36 more). One-source forms --
# `~a`, float fabs, negate and -fabs -- move bit 3 alone and hold bit 4 clear,
# which is what a missing second operand should do.
#
# So a table keyed on the whole byte keys on the form AND on the liveness of
# the code around it, and misses the same instruction whenever an operand
# happens to be reused. In the 534-shader corpus every class-3 logic form is
# written with both operands dead, which is why this never surfaced there. The
# real binaries carry 0x06, 0x26, 0x27, 0x33 and 0x36 as well, the live-operand
# variants of 0x0e, 0x3e, 0x3f, 0x3b and 0x3e; of those only 0x33 is reached by
# the existing bit-3 mask.
CLASS3_LIVE_BITS = 0x18

# What is left of byte[2] once the flags are removed: the low three bits, which
# are the opcode, and bit 5, which is the established feeds-another-instruction
# flag and is kept in the key because the tables were measured with it. Bits 6
# and 7 are the destination's high bits (see Insn.reg_ext) and were already
# masked off in the length path; masking them here too is the same fact applied
# to the operand path. The high-pressure streams are where it bites -- their
# allocator runs past register 63, so the same int xor presents as 0x46, 0x86
# and 0xc6 as well as 0x06.
CLASS3_ID_MASK = 0x27

# The class-3 logic family's length, keyed on that identity instead of on the
# whole byte. FORM_LEN was measured over a corpus whose operands are all dead
# and whose allocator never left the low registers, so it carries one key per
# (form, liveness, destination-high-bits) combination that happened to occur --
# 0x06, 0x0e, 0x1e, 0x0f, 0x1f, 0x27, 0x2f, 0x3e, 0x3f, all at ten bytes -- and
# misses the rest of the same form. The high-pressure streams present 0x07,
# 0x16, 0x17, 0x26, 0x2e, 0x36, 0x37 and, with the destination past register
# 63, 0x46, 0x47, 0x86 and 0xc6; the generic class-3 extension rule then sizes
# the byte[4]=0x00 half of them at SIX, which is where those streams lost their
# framing. `fb 5d 47 0b 00 14` is an `and` in the same shape as
# `0b 05 1f 01 00 00 00 80 00 00`, ten bytes, not six.
#
# Consulted after the exact key and after the destination-masked key, so every
# entry that was actually measured keeps the length it was measured at. Only
# the ten-byte logic family is folded this way: the 4- and 8-byte class-3
# entries have one or two witnesses each, and generalising those over the flag
# bits would admit two dozen further byte[2] values on no evidence.
CLASS3_LOGIC_LEN = {
    (0x06, 0x00): 10,
    (0x06, 0x20): 10,
    (0x07, 0x00): 10,
    (0x26, 0x00): 10,
    (0x27, 0x00): 10,
}

# Masking those two bits off makes 0x1e and 0x06 the same key, and 0x06 is
# ALSO what a one-source float form presents: `fabs(a)` is
# `0b 01 0e 09 02 02 00 80 00 00`, whose byte[3] is not a register at all.
# byte[5] bit 1 separates them, and it is derived rather than assumed:
#
#     uint a & b            0b 05 1f 01 00 00 ...   byte[5] 0x00
#     uint a | b            0b 05 1f 01 02 08 ...   byte[5] 0x08
#     uint a ^ b            0b 05 1e 01 02 08 ...   byte[5] 0x08
#     uint a & 7            0b 01 0f 87 10 02 ...   byte[5] 0x02
#     uint a & 0xff         0b 01 1f ff 10 02 ...   byte[5] 0x02
#     uint a ^ 0x80000000   0b 01 0e 09 02 0a ...   byte[5] 0x0a
#     float -a              0b 01 0e 09 02 0a ...   byte[5] 0x0a
#
# The last two are byte-for-byte identical, which is what says the float sign
# operations ARE this integer form and not a separate one. Across every pair
# the register/immediate distinction moves byte[5] bit 1 and leaves bit 3 --
# the negate modifier already established on the arithmetic class -- to track
# whether the second input is complemented. So bit 1 set means byte[3] is an
# immediate; it is a register only when bit 1 is clear.
#
# This is a correction as well as an extension: `0b 03 3f ff 10 02 00 00 00 00`
# in bitwise_ops has byte[2] 0x3f, which the exact-match table admits, and
# byte[5] 0x02 -- an immediate 0xff, which the table was reading as register
# 0x3e.
CLASS3_SRC1_IMM = 0x02

# The same set keyed on identity rather than identity-plus-liveness. The 4-byte
# members are kept out: they have no byte[5] to gate on, and 0x23 -- which is
# 0x3b with both flags clear -- has never been observed with a second register
# operand.
CLASS3_TWO_SRC_ID = frozenset(x & CLASS3_ID_MASK for x in (0x1E, 0x1F, 0x3E, 0x3F))


def _c3_two_src(raw):
    """Whether a class-3 instruction carries a second REGISTER source."""
    if len(raw) < 6:
        return raw[2] in CLASS3_TWO_SRC
    if raw[5] & CLASS3_SRC1_IMM:
        return False
    return (raw[2] & CLASS3_ID_MASK) in CLASS3_TWO_SRC_ID


# Class-3 byte[2] values that do NOT carry the class-7 slot@50 source.
CLASS3_NO_SLOT50 = frozenset((0x3A, 0x3B, 0x3C))

# Class-3 byte[2] values whose form is 4 bytes.
CLASS3_FOUR_BYTE = frozenset((0x3A, 0x3B, 0x3C))

# Also 4 bytes, but matched on the WHOLE byte[2] rather than through
# CLASS3_FOUR_BYTE's flag mask, which would open 0x01, 0x21 and 0x29 with it.
#
# `5b 0c 09 00` occurs once in the whole corpus, in Apple's prefix scan, and
# the length is forced by the source line it implements. `temp[tid] += val` is
# a threadgroup load, an add and a threadgroup store; the load
# (`67 02 54 0a 04 04 ...`) and the add (`89 0b 1c 0f 00 c0`, destination 0x10)
# are already framed, and at four bytes what follows is
# `e7 02 54 10 04 04 00 00 44 03 00 30 02 00` -- a threadgroup store whose
# byte[3] is 0x10, exactly the register the add wrote, and whose fourteen bytes
# end on the barrier that the next source line emits. At any other length there
# is no store at all between the add and the barrier, the add's result is read
# by nothing, and the bytes of the store decode as two further instructions.
#
# byte[4] is what the generic class-3 extension rule reads, and at four bytes
# byte[4] is the store's own 0xe7 -- which sets both extension bits and is why
# the rule sized this at twelve and swallowed the store whole.
CLASS3_FOUR_BYTE_EXACT = frozenset((0x09,))

MATH_ACCUMULATES = frozenset((0x00, 0x08, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40))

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
    (0x54, 0x02, 0x00),  # 50
    (0x54, 0x02, 0x10),  # 89
    (0x54, 0x03, 0x10),  # 28
    (0x54, 0x03, 0x18),  # 14
    (0x56, 0x02, 0x00),  # 12
    (0x56, 0x03, 0x18),  # 32
}

# Cross-lane operations, keyed (byte[2], byte[7]). Every entry is a
# single-instruction body -- the whole region between the loads and the store
# is the one instruction, so its length IS its byte count, and its destination
# is the register the store reads:
#
#   simd_shuffle_down(a,1)   c7 05 56 04 03 00 02 2c 02 00      10
#   simd_shuffle_up(a,1)     47 05 56 04 03 00 02 2c 02 00      10
#   simd_shuffle_xor(a,1)    c7 04 56 00 02 00 02 2c 04 00      10
#   simd_broadcast(a,0)      47 04 56 00 02 00 00 2c 04 00      10
#   quad_shuffle_xor(a,1)    c7 00 56 00 02 00 02 2c 04 00      10
#   simd_sum(a)              3f 06 56 00 02 00 14 12             8
#   simd_max(a)              bf 07 56 00 02 00 08 12             8
#   simd_prefix_exclusive_sum(a)
#                            3f 06 56 00 02 00 14 32             8
#
# byte[7] rather than byte[1] or byte[0] because byte[0] carries the
# destination here as everywhere else -- 0xc7 and 0x47 are the same shuffle
# written to different registers as well as down against up -- and byte[1]
# varies with the operation. byte[7] is 0x2c on every shuffle and 0x12 or 0x32
# on every reduction, and across the whole 534-shader corpus no math
# instruction with byte[2] 0x54 or 0x56 carries any of those three values, so
# the key cannot collide with an established length.
SIMD_LEN = {
    (0x54, 0x2C): 10,
    (0x56, 0x2C): 10,
    (0x54, 0x12): 8,
    (0x56, 0x12): 8,
    (0x54, 0x32): 8,
    (0x56, 0x32): 8,
}

# ---------------------------------------------------------------------------
# Cross-lane (SIMD-group and quad-group) forms sit in class 7 and are separated
# from the rest of it by byte[0]'s upper five bits -- the same operation-family
# field MATH_LEN_FAM already keys on. These families are disjoint from every
# family the scalar corpus produces (the 534 self-compiled shaders use only
# 0x18, 0x20, 0x28, 0x98, 0xa0 and 0xa8), so they cannot re-size anything that
# already decodes.
#
#   0x30 / 0xb0   quad-group reduction        8 bytes
#   0x38 / 0xb8   SIMD-group reduction        8 bytes
#   0x40 / 0xc0   shuffle                    10 bytes
#   0x10          active-thread mask         10 bytes
#   0x90          ballot                     12 bytes
#
# byte[0] bit 7 selects the second member of an operation pair: at the
# reduction families it is (and, or), (xor, add), (min, max) signed,
# (min, max) unsigned and (add, mul) at either float width, chosen by byte[1]'s
# low three bits; at the shuffle families it is (shuffle, shuffle_xor) when
# byte[1] bit 0 is clear and (shuffle_up, shuffle_down) when it is set.
#
# byte[1]:
#     bit 2   SIMD-group scope (set) or quad-group scope (clear) -- shuffles
#     bit 0   the lane operand is a DELTA from the current lane (shuffle
#             up/down) rather than an absolute index -- shuffles
#     bit 4   the lane operand is a REGISTER rather than an immediate
#     bits 0-2 at the reduction families, the (operation, operand type) pair
#
# Lengths measured on single-instruction bodies -- the body between the load
# and the store is one instruction, so its length is its byte count, and its
# destination byte[3] is checked against the register the store reads. 216
# such bodies across float, half, int and uint. They agree with SIMD_LEN
# above, which reaches the same six lengths through (byte[2], byte[7]); the
# two keys are kept because they were derived independently and neither
# contradicts the other anywhere.
SIMD_REDUCE_FAM = frozenset((0x30, 0x38, 0xB0, 0xB8))
SIMD_SHUFFLE_FAM = frozenset((0x40, 0xC0))
SIMD_BALLOT_FAM = 0x90
SIMD_MASK_FAM = 0x10

SIMD_LEN_FAM = {}
for _f in sorted(SIMD_REDUCE_FAM):
    for _b in range(8):
        SIMD_LEN_FAM[(_f, _b)] = 8
for _f in sorted(SIMD_SHUFFLE_FAM):
    for _b in (0x0, 0x1, 0x4, 0x5):
        SIMD_LEN_FAM[(_f, _b)] = 10
SIMD_LEN_FAM[(SIMD_MASK_FAM, 0x2)] = 10  # quad active-thread mask
SIMD_LEN_FAM[(SIMD_MASK_FAM, 0x7)] = 10  # SIMD active-thread mask
SIMD_LEN_FAM[(SIMD_BALLOT_FAM, 0x3)] = 12  # quad_ballot
SIMD_LEN_FAM[(SIMD_BALLOT_FAM, 0x7)] = 12  # simd_ballot
MATH_LEN_FAM.update(SIMD_LEN_FAM)

OPCODE = {4: "fadd", 5: "fmul", 6: "fma"}

# byte[8] of the class-7 rounding family. One shader per row, the builtin the
# only thing that changed, and the same four values at both widths:
#
#     float rint(a)   2f 00 56 00 02 00 b0 40 00 00
#     float floor(a)  2f 00 56 00 02 00 b0 40 02 00
#     float ceil(a)   2f 00 56 00 02 00 b0 40 04 00
#     float trunc(a)  2f 00 56 00 02 00 b0 40 06 00
#     half  rint(a)   2f 00 56 02 02 04 ac 60 00 00
#     half  floor(a)  2f 00 56 02 02 04 ac 60 02 00
#
# It does NOT generalise into a rounding mode carried by other operations,
# which was worth checking and is a negative: the byte exists at the same
# offset on the neighbouring class-7 families and is zero in all of them --
# rsqrt `af 01 56 00 02 00 b0 40 00 00`, exp2 `af 02 ...`, log2 `2f 02 ...`,
# sqrt `2f 01 56 04 03 00 92 40 00 00` -- so it selects a mode within the
# rounding operation rather than qualifying arithmetic generally. `fract(a)`
# is the cross-check that it means what it says: it compiles to this form with
# byte[8]=0x02, the floor, followed by a subtract.
ROUND_MODE = {0x00: "rint", 0x02: "floor", 0x04: "ceil", 0x06: "trunc"}

# byte[6..7] of a class-7 unary form is a WIDTH marker, not part of the
# operation. The float group was named first and the half group looked like a
# different sub-form; they are the same seven operations twice.
#
# Every line below is a single-instruction body, and the two columns differ in
# nothing but byte[6..7] -- same byte[0] bit 7, same byte[1], same byte[8]:
#
#                    float (b0 40)              half (ac 60)
#   rint      2f 00 56 00 02 00 b0 40 00 00   2f 00 56 02 02 04 ac 60 00 00
#   floor     2f 00 56 00 02 00 b0 40 02 00   2f 00 56 02 02 04 ac 60 02 00
#   ceil      2f 00 56 00 02 00 b0 40 04 00   2f 00 56 02 02 04 ac 60 04 00
#   trunc     2f 00 56 00 02 00 b0 40 06 00   2f 00 56 02 02 04 ac 60 06 00
#   rsqrt     af 01 56 00 02 00 b0 40 00 00   af 01 56 02 02 04 ac 60 00 00
#   exp2      af 02 56 00 02 00 b0 40 00 00   af 02 56 02 02 04 ac 60 00 00
#   log2      2f 02 56 00 02 00 b0 40 00 00   2f 02 56 02 02 04 ac 60 00 00
#
# Seven operations, one width apart each, and the operation selector is
# identical down the pair. A second sweep that reaches these forms through a
# different expression shape moves byte[2] from 0x56 to 0x54 and leaves
# byte[6..7] alone, so the marker does not track the operand flags byte.
#
# `1.0/a` is NOT in this table. It is af 00 56 00 02 00 10 48 20 00 at float
# and af 00 56 02 02 04 10 46 30 00 at half: byte[6] agrees at 0x10 but
# byte[7] does not, so whatever distinguishes those two is not the marker
# below and the form stays unnamed rather than borrowing this one's rule.
MATH_UNARY_WIDTH = {b"\xb0\x40": "f32", b"\xac\x60": "f16"}

# The widening multiply, selected by byte[8] on the 12-byte class-7 form.
#
# Established over SINGLE-INSTRUCTION bodies, which is the only tier that
# identifies an operation here: a shader that divides contains a mulhi whether
# or not it is "a mulhi shader", so measuring over whole streams says ten
# operations reach this value and means nothing.
#
#   byte[8] 0xd0   mul, madd, msub -- the low multiply, with an optional addend
#   byte[8] 0xe0   mulhi           -- both signednesses
#   byte[8] 0xf0   extract_bits    -- and byte[0] & 0xf8 is 0xa0 there, not 0x98
#
# byte[8] survives reallocation, which byte[5] and byte[6] do not: `a*b` and
# `(a+b)*(c+d)` are both 0xd0 with different operand slots, `mulhi(a,b)` and
# `mulhi(a+b,c+d)` both 0xe0.
#
# Corroborated in Apple's own code, independently of the probes. The two
# instructions this names across the thirteen binaries both sit in the
# unsigned divide-by-constant idiom -- widening multiply, then a low multiply
# (byte[8] 0xd0 or 0x50), then two `csel.ult` corrections -- in
# atomic_histogram and shared_reduce, which share no source. That is where a
# widening multiply belongs and it is not where anything else does.
#
# Signedness is NOT claimed. byte[10] is 0x1e for int and 0x0a for uint on the
# probes, but the two real instructions carry 0x02 and 0x0a, so whatever that
# byte holds is not a signedness bit alone.
# byte[8]'s low two bits belong to slot@59 -- (byte[7] >> 3) | ((byte[8] & 3)
# << 5) -- so the selector is bits 2-7 and not the whole byte. Claiming the
# byte outright would contradict the operand model a few hundred lines below,
# and would silently stop naming a mulhi whose third slot names a register
# above 31. Masking admits nothing new on either corpus (2 real and 2 corpus
# instructions either way); it is a consistency fix, not a widening.
# WHY THE GRAMMAR CANNOT RENDER THIS NAME, measured rather than assumed,
# because two plausible fixes were tried and neither worked.
#
# The generator names a rectangle by splitting it until one name covers it.
# Isolating a mulhi means pinning byte[1] to 0x00 AND byte[8] to this
# selector: whole bytes, because flipping any bit of either leaves the corner,
# so the "bits that move the name" set IS the whole byte in both cases. That
# is a span near 2**14, against a sampling budget of 2**8.
#
#   raising SPLIT_MAX 256 -> 1024   no change. Same 173 mnemonics, same 474
#                                   and 4856 exact, still no mulhi, and 1591
#                                   MORE constructors. Pure cost.
#   seeding the hot-byte sweep      byte[1] becomes hot, which it was not
#   with real instructions          before, and nothing else moves: same exact
#                                   counts, three FEWER names, no mulhi.
#
# So this is structural, not a tuning knob, and the two obvious fixes are
# recorded as failures so the next person does not re-run them. Ghidra's
# output is unchanged either way -- it reads `math?` before and after -- and
# `covers` treats that as an honest generalisation, so the decoder gets the
# name and the grammar keeps a true weaker one.
MULHI_FAM = 0x98
MULHI_SEL_MASK = 0xFC
MULHI_SEL = 0xE0


# ---------------------------------------------------------------------------
# Control flow: the execution mask, and one branch form.
#
# Divergence is NOT lowered to a jump per arm. `if (a[idx] > b[idx]) { ... }`
# compiles to a comparison, a 4-byte mask push, the body verbatim, and a 6-byte
# mask pop -- and the bytes of the push and the pop are IDENTICAL whether the
# body is one store or forty, so neither carries a displacement. That is an
# execution mask and a stack, not a branch.
#
# There IS a branch, emitted alongside the mask ops as the "no lane is active,
# skip ahead" shortcut and as the loop back edge. It is the only form here with
# a displacement.
#
# All five forms present byte[0] & 0x07 == 7 -- the same low three bits as the
# math class -- with byte[0] itself 0x0f or 0x8f. byte[1] selects the form:
#
#   b1  b2      len  form
#   00  54      10   branch, displacement in byte[3..8]  (backward, seen as
#                    the loop back edge)
#   01  54      10   branch, displacement in byte[3..8]  (forward, over the
#                    then-arm or the whole loop)
#   04  04/24    4   else -- swap the mask against the saved condition
#   04  54       4   loop-latch mask test (byte[0] = 0x8f), immediately before
#                    the backward branch
#   05  54       4   if -- push the mask
#   06  04       6   endif -- pop the mask
#
# The displacement is a SIGNED LITTLE-ENDIAN field at byte[3], counting BYTES
# from the branch instruction's OWN first byte. Established without any
# reference decoder, by growing the guarded body one store at a time:
#
#   body stores  1    2    3    4    6    8   12   20   40   2400
#   byte[3..]    -   44   62   80   bc   f8 7001 6002 b804 406001
#   value        -   68   98  128  188  248  368  608 1208  90176
#   i+value      -  174  204  234  294  354  474  714 1314  90282
#
# and i+value lands on the matching endif (or, in the nested case, on the
# matching else) every time. The magnitude is exercised over 24 bits; the
# backward form fills byte[3..8] with the sign extension
# (`92 e6 ff ff ff ff` = -6510 at offset 6638 targets 128), so the field is
# read as 48 bits signed. byte[9] is 0x00 in every observation.
#
# WHAT byte[3] CARRIES, form by form. Each of these was measured by holding
# everything else constant and varying one thing in the Metal source.
#
# `endif` -- byte[3] is a POP COUNT, not a register. Nesting n `if`s around one
# store and reading off the endifs the compiler emits:
#
#   depth  1    2    3      4      5
#   endifs 01   02   02 01  02 02  02 02 01
#
# the counts SUM to the depth at every n, and no single count exceeds 2. A
# register name does not add up; a stack-pop count does. byte[4] and byte[5]
# are 0x00 in all 150 occurrences across the control-flow corpus and the
# thirteen M4 binaries. So the mask state is a STACK, addressed by discipline
# rather than by name -- which is also why the push carries no destination.
#
# `br` -- byte[3..8] is the displacement above and byte[9] is 0x00 in all 44
# occurrences. Every byte is accounted for; there is no register field.
#
# `else` -- byte[3] is 0x19 in all seven occurrences, across six comparison
# operators, three scalar types, three else-arms in one stream with three
# different conditions, and a nested else-if. It does not move with the
# condition, with the register allocation, or with the nesting, so it is part
# of the encoding rather than an operand.
#
# `if` -- byte[3] IS an operand, and it names a PREDICATE. Six structurally
# identical guards in one shader -- `if (p_k) { out[idx+k] = k.5f; }` for
# k = 0..5 -- produce five different byte[3] values, 0x01 0x05 0x09 0x11 0x15,
# and each equals byte[0] >> 3 of the comparison that computed that condition.
# A second round of the same six guards later in the stream repeats the same
# values with NO comparison in between, so the field names a value that
# persists rather than testing a flag the previous instruction left behind.
#
# BIT 5 OF byte[3] INVERTS the predicate. This is a single-instruction minimal
# pair: `a > b` and `a <= b` compile to the SAME comparison, byte for byte, and
# differ only in the mask push --
#
#   int  a >  b   0a 03 3a 05 06 c0   then  0f 05 54 01
#   int  a <= b   0a 03 3a 05 06 c0   then  0f 05 54 21
#   int  a <  b   0a 03 3a 05 07 c0   then  0f 05 54 01
#   int  a >= b   0a 03 3a 05 07 c0   then  0f 05 54 21
#   uint a >  b   0a 03 3a 05 04 c0   then  0f 05 54 01
#   uint a <= b   0a 03 3a 05 04 c0   then  0f 05 54 21
#
# -- and across four scalar types, six operators and four right-hand sides
# (a register, 0, 3 and 127) the operator pairs that are exact negations are
# exactly the pairs that share a comparison and differ by 0x20.
#
# BIT 1 of the field is a modifier and NOT part of the name. At float precision
# `a == b` is `0a 03 3b ...` and `a != b` is `1a 03 3b ...` -- the same
# comparison with byte[0] bit 4, which is bit 1 of the field, set -- and the
# mask push that consumes either reads 0x01. Masking bit 1 off both sides takes
# the comparison-to-push correspondence from 237/285 to 285/285 over the
# control-flow corpus, the six-operator by four-type sweep and the thirteen M4
# binaries. Every mask push in every one of them that does not carry the loop
# constant below names a predicate an earlier comparison wrote.
#
# THE PREDICATE FILE IS NOT THE GENERAL REGISTER FILE, so `srcs` -- which is
# the general namespace, and which every coverage tool here merges into one set
# of numbers -- reports the empty tuple and the predicate is reported by
# `pred_src` instead. Reading byte[3] as an ordinary f32 source field names
# general register byte[3] & ~1, and that reading is contradicted 15 times in
# the control-flow corpus -- 10 of them in the `npred` family alone -- by a
# class-4 mov, whose destination rule is established five independent ways,
# writing exactly that register BETWEEN the comparison and the push. In `npred3` the comparison at 282 has byte[0] = 0x2a, the mov at
# 288 writes general register 4 with the constant 2.5f, the store at 330 reads
# that 2.5f back, and the push at 296 reads 0x05. Under one file the guard
# tests a float constant; under two nothing collides. The mirror case settles
# the comparison end of it: in `npred6` a mov at 356 puts 0.5f in general
# register 16, the store at 602 reads that 0.5f back, and the comparison at 482
# claims register 16 in between -- so the comparison does not write the general
# register its byte[0] field would name either.
#
# WHAT IS NOT ESTABLISHED. The mask push in a loop body carries the CONSTANT
# 0x1a in all twelve occurrences -- both bodies of a doubly nested loop carry
# it at once, so it cannot be an allocated name -- and no comparison in the
# decoded region writes it. The loop latch's byte[3] takes 0x02, 0x22 and 0x26,
# tracking loop nesting; its low two bits are 0b10 where a mask push reading a
# comparison always has 0b01, and the values it names are EVEN while no
# comparison field is ever even, so it is not reading a compare predicate.
# `pred_src` reports None there rather than a guess.
CTRL_FORMS = {
    (0x00, 0x54): (10, "br"),
    (0x01, 0x54): (10, "br"),
    (0x04, 0x04): (4, "else"),
    (0x04, 0x24): (4, "else"),
    (0x06, 0x24): (6, "endif"),
    (0x04, 0x54): (4, "latch"),
    (0x05, 0x54): (4, "if"),
    (0x05, 0x56): (4, "if"),
    (0x06, 0x04): (6, "endif"),
}

# byte[0] values that introduce a control instruction. Kept as an explicit
# whitelist rather than a mask on the low three bits: those bits are shared
# with the math class, and no math form measured anywhere in the corpus
# presents byte[0] & 0xf8 in {0x08, 0x88}, so the pair below is what has
# actually been observed and nothing wider is claimed.
CTRL_B0 = (0x0F, 0x8F)


# Bit 5 of a control instruction's byte[3] inverts the predicate it reads, and
# bit 1 is a modifier rather than part of the name; PRED_NAME is what is left.
# See the minimal pairs beside CTRL_FORMS.
CTRL_PRED_INVERT = 0x20
PRED_NAME = 0x1D

# The predicate a loop-body mask push reads: byte[3] is the raw 0x1a, so the
# name after masking bit 1 off is 0x18. Constant across every loop in the
# corpus, including both bodies of a nested pair at once, and written by no
# comparison in the decoded region -- so it is named but not resolved.
CTRL_LOOP_PRED = 0x18


def ctrl_form(text, i):
    """(length, name) for a control instruction at offset i, or None."""
    if text[i] not in CTRL_B0 or i + 3 >= len(text):
        return None
    return CTRL_FORMS.get((text[i + 1], text[i + 2]))


# Class-2 byte[2] values whose form is 4 bytes, recognised from byte[2] alone
# and BEFORE any key that reads byte[4] -- at four bytes byte[4] belongs to the
# next instruction. Same shape of rule as CLASS3_FOUR_BYTE.
CLASS2_FOUR_BYTE = frozenset((0x03,))

# Class-3 byte[2] values that MOVE a value into the destination and read no
# register operand: 4 bytes, and byte[1] is not a source.
#
# 0x00 has direct single-instruction evidence: the whole body of
# `out[idx] = 0.0f` is `0b 00 00 00`, four bytes, and the store reads
# register 0 -- which is (byte[0] >> 3) & ~1. Reading byte[1] as a source
# there names register 0, which nothing wrote.
#
# 0x20 is weaker -- it appears only inside loops (`5b 00 20 00`), where four
# bytes is the length under which the surrounding stream tiles exactly onto
# already-established forms and the mask ops sit where the source says they
# should. Recorded at that strength.
#
# 0x21 is fixed by a BRANCH DISPLACEMENT, which is ground truth the decoder
# cannot manufacture. Apple's shared reduction has `3b 02 21 00` at offset 134
# and its loop back edge, `0f 00 54 82 ff ff ff ff ff 00` at 268, carries -126
# and therefore targets 142. 142 is an instruction boundary only if 0x21 is
# four bytes: the byte[4] extension rule sizes it 12 and swallows the mask
# push at 138, and then the loop has no entry point at all.
#
# byte[1] is 0x02 on that instruction, which may well be a source register --
# register 2 was written four bytes earlier. It is NOT reported as one: the
# form's operand layout is not established, and a plausible-looking source
# that happens to name a live register is exactly the claim this work has
# been wrong about before.
CLASS3_MOV = frozenset((0x00, 0x20, 0x21))

# Class-3 byte[2] value that COPIES A REGISTER into the destination: 4 bytes,
# and byte[1] IS the source register -- the counterpart of CLASS3_MOV, which
# is the same shape with no register operand. Bit 0 of byte[2] separates them.
#
# Derived by differential compilation against Apple's own binaries. Both
# `scan_prefix` and `tiled_matmul` hoist a loop-invariant constant into the
# loop preheader and initialise a value with it inside the loop. With the
# constant at 0.0 the in-loop instruction is `7b 00 00 00` / `9b 00 00 00` --
# byte[2] 0x00, an immediate. Changing ONLY that constant in the source turns
# the preheader instruction into a class-4 literal move whose destination is
# R, and the in-loop instruction into `7b R 01 00` / `9b R 01 00`. byte[1]
# carries R exactly, in five builds covering four different R, including one
# build with two live hoisted constants at once (`8b 04 01 00` reading the
# register holding 5.0 and `ab 0a 01 00` reading the one holding 3.0), so the
# match is not an artefact of a single allocation.
#
# The length is fixed by byte-exact differential tiling, not by a score: with
# the constant changed, the variant stream is identical to the baseline from
# the byte after this instruction to the end marker (628 bytes in
# tiled_matmul, 146 in scan_prefix). Four bytes is the only length under which
# an already-framed remainder stays framed. It is independently confirmed by
# what the wrong length destroys: with tileB's else-value set to 3.0 the
# fallback sizes `ab 04 01 00` at twelve and swallows the threadgroup store
# that follows it -- `e7 02 56 10 18 18 00 00 44 03 00 30 02 00`, byte for
# byte the same store form the unmodified shader carries twice. At four the
# store reappears.
#
# The source is read through the shared class-3 rule, byte[1] & 0x7E with bit
# 7 as the modifier flag, which is what the established byte[2] 0x09 copy
# (`5b 0c 09 00`, source register 12) already uses.
CLASS3_COPY = frozenset((0x01,))

# Class 4 -- reported as kind "mov", the name three independent derivations
# converged on; it is the one class that covers both a literal and a special-
# register read, and a mov from a special register is the general case. The
# low three bits classify() previously rejected outright, which
# is what "unrecognised instruction byte 0x1c / 0x14 / 0x24 / 0x34 / 0x54 /
# 0x0c" always was. Keyed on byte[2] with bit 5 cleared, because bit 5 of
# byte[2] is the feeds-another-instruction flag on classes 2 and 3 (0x1e
# against 0x3e, 0x1f against 0x3f) and is not length-bearing here either:
# Apple's prefix scan carries `5c 81 22 00 00 00 00 00` -- byte[2]=0x22, which
# is 0x02 with bit 5 -- at eight bytes, framed by the mask push that follows.
#
#   byte[2] 0x02          8 bytes   a 32-bit literal into a register
#   byte[2] 0x10/11/14    4 bytes   a special register read
#   byte[2] 0x00          6 bytes   framed against a barrier in scan_prefix
#   byte[2] 0x06          8 bytes   framed against a loop latch
#   byte[2] 0x43          6 bytes   framed against a mask push
#
# byte[2] 0x67 was recorded here as a 16-byte atomic read-modify-write, the
# last instruction before the end marker in both `atomic_fetch_add` shaders.
# It is NOT one instruction. Those sixteen bytes are `0c 01 | 67 01 54 ...`:
# the two-byte literal 1 and then the fourteen-byte device atomic that adds
# it, which is what `atomic_fetch_add(&h[bin], 1)` says and what byte[0]=0x67
# with byte[1] bit 0 set independently identifies. The entry is removed rather
# than kept as a duplicate encoding of the same bytes.
#
# The literal form is fixed by single-instruction bodies: `out[idx] = 3.5f`
# has the body `0c 80 02 40 00 00 00 03` and nothing else, at eleven distinct
# constants (0.5, 1.0, 2.0, 3.5, -1.0, 1234.5, 1e30, 1e-30, pi, and the
# integers 1, 2, 7, 255, 256, 65535, 1234, -1, -1234, 2^31-1), and the
# register the store reads is the one byte[0] names.
#
# The special-register form is the four-byte preamble the decoder already
# special-cased at offset 64 as `?? a0 10 06`, generalised: byte[1] selects
# WHICH special register, and the form occurs mid-stream too. Measured by
# swapping the kernel's index parameter --
#
#   thread_position_in_grid        1c a0 10 06
#   threadgroup_position_in_grid   0c 9c 10 06 / 3c 9c 10 26
#   thread_index_in_threadgroup    04 a7 10 06 / 24 a7 10 46
#   thread_position_in_threadgroup 04 a4 10 06
#   thread_index_in_simdgroup      04 82 10 06
#
# -- and a kernel taking three of them at once opens with three of these back
# to back, which frames them at four bytes against the load that follows.
#
# The DESTINATION of the literal form is (byte[0] >> 3) & ~1, the same field
# every other class uses, checked against the store's own source field:
# `out[idx] = 1234.5f; out[idx+1] = 77.25f; out[idx+2] = 3.5e20f;` compiles to
# three of these -- `4c 80 02 44 ...`, `3c 80 02 42 ...`, `1c ce 02 60 ...` --
# naming registers 8, 6 and 2, and the three stores read 0x08, 0x06 and 0x02 in
# that order.
#
# No sources are reported, and no destination for the OTHER byte[2] values: the
# literal's own 32-bit field is not laid out in any way this work has
# established (`3.5f` is `40 00 00 00 03` in byte[3..7] and `1.0f` is
# `3e 00 00 00 0c`, which is not a shift of the IEEE word), and the special
# register form's destination field has not been separated from a load's in
# any stream that would test it.
CLASS4_LEN = {0x00: 6, 0x02: 8, 0x06: 8, 0x10: 4, 0x11: 4, 0x14: 4, 0x43: 6}

# byte[1] of a class-4 special-register read. One build per entry, each with a
# body of exactly one such read plus the store, so the association is direct.
# Three separate derivations produced overlapping subsets of this map and
# agreed on every value they shared.
SR_NAMES = {
    0x82: "thread_index_in_simdgroup",
    0x85: "simdgroup_index_in_threadgroup",
    0x98: "threads_per_threadgroup.x",
    0x99: "threads_per_threadgroup.y",
    0x9A: "threads_per_threadgroup.z",
    0x9C: "threadgroup_position_in_grid.x",
    0x9D: "threadgroup_position_in_grid.y",
    0x9E: "threadgroup_position_in_grid.z",
    0xA0: "thread_position_in_grid.x",
    0xA1: "thread_position_in_grid.y",
    0xA2: "thread_position_in_grid.z",
    0xA4: "thread_position_in_threadgroup.x",
    0xA5: "thread_position_in_threadgroup.y",
    0xA6: "thread_position_in_threadgroup.z",
    0xA7: "thread_index_in_threadgroup",
    0xA8: "dispatch_threads_per_threadgroup.x",
    0xA9: "dispatch_threads_per_threadgroup.y",
    0xAA: "dispatch_threads_per_threadgroup.z",
}

# The 32-bit literal of the eight-byte class-4 form, as (byte, shift, width)
# pieces of the value, low bits first. Solved by compiling `out[idx] = (1u <<
# k)` for every k from 0 to 31 and reading off which bit moved; checked
# against 0x1234, 0xffff, 0x123456, 0x7fffffff, 0xdeadbeef, 1.0f, 0.5f, -1.0f
# and (half)1.0, where it reproduces every byte exactly, and it predicts all
# eleven of a set of constants it was never fitted on -- including the
# 0x7f/0x80 short/long boundary and negative values.
#
# It also reproduces the two witnesses recorded independently above, which is
# what settles the note beside CLASS4_LEN that "the literal is not laid out in
# any way this work has established": `0c 80 02 40 00 00 00 03` reads
# 0x40600000, which is 3.5f, and `?? ?? 02 3e 00 00 00 0c` reads 0x3f800000,
# which is 1.0f. The layout is not a shift of the IEEE word -- it is this
# scatter -- and the two shaders that produced those bytes are named for 3.5f
# and 1.0f.
MOV_IMM_PIECES = (
    (1, 0, 7),  # value bits 0-6
    (4, 1, 4),  # value bits 7-10
    (5, 2, 2),  # value bits 11-12
    (6, 0, 8),  # value bits 13-20
    (7, 0, 4),  # value bits 21-24
    (3, 1, 7),  # value bits 25-31
)

# byte[6] of a class-5 texture instruction. Every entry is the Metal call that
# emitted it; the byte also moves with the coordinate count, so these are
# (operation, dimensionality) pairs rather than a pure opcode.
TEX_OPS = {
    0x00: "gather.2d",
    0x03: "read.2d_array",  # constant array index
    0x09: "sample.2d",
    0x17: "read.2d",
    0x79: "read.3d",
    0x80: "read.1d",
    0x97: "read.2d_array",  # register array index
}

# byte[3..4] of the six-byte threadgroup barrier. Each is the Metal flag that
# produced it, measured on a single-instruction body; a combined flag lowers
# to two or three of these back to back, which confirms the six-byte length a
# second time by multiples. simdgroup_barrier() at any flag emits NOTHING,
# which is the negative result that says the form is threadgroup-scoped.
BARRIER_NAMES = {
    (0x61, 0x09): "barrier.threadgroup",
    (0x85, 0x08): "barrier.device",
    (0x41, 0x09): "barrier.none",
    (0x51, 0x0E): "barrier.texture",
    (0xD1, 0x0E): "barrier.texture2",
}


def class6_len(text, i):
    """Length of a class-6 instruction at offset i, or None.

    Low three bits 6 -- the same three bits the end marker carries, which is
    why it never surfaced: 0x0e is matched whole, before any class dispatch.
    Two forms are observed, both immediately before a loop latch:
    `06 00 00 00 00 00` (an early `return` inside a loop) and
    `26 81 07 02 80 06` (a `break`), six bytes each. Both agree with the
    byte[4] extension rule classes 2 and 3 use -- 6 + 2*bit0 + 4*bit1 -- with
    byte[4] 0x00 and 0x80 respectively, so that is what is applied rather than
    a flat six. No destination, no sources: neither is established.
    """
    if (text[i] & 0x07) != 0x06 or i + 4 >= len(text):
        return None
    b4 = text[i + 4]
    return 6 + 2 * (b4 & 1) + 4 * ((b4 >> 1) & 1)


def mem_len(text, i):
    """Length of the 14-byte memory class at offset i -- 12 for one form.

    byte[1]'s low two bits select the address space and whether the access is
    atomic, and a threadgroup atomic read-modify-write is two bytes shorter
    than everything else in the class. Measured by exact accounting on the
    threadgroup-atomic shaders (see MEM_ATOMIC above), where the rest of the
    stream is the entry special-register read, one load, one further
    special-register read and the end marker.
    """
    return 12 if (text[i + 1] & 0x03) == 0x03 else 14


def mem_kind(b0, b1):
    """Report "load", "store" or "atomic" for a memory-class instruction.

    A read-modify-write is not a load: it writes memory, and it does not write
    a register either -- the old value is delivered by the class-4 instruction
    that follows it (see Insn.atomic_srcs). Reporting it as a load would put
    its byte[3] into the set of registers something wrote, which is exactly
    the kind of invented writer that makes an unread destination look read.
    """
    if (b1 & MEM_ATOMIC) and b0 == LOAD:
        return "atomic"
    return "load" if b0 == LOAD else "store"


CLASS3_FLAG_BITS = 0x28


def _b2set(b2, st):
    m = ~CLASS3_FLAG_BITS & 0xFF
    return (b2 & m) in {x & m for x in st}


def imm_form(text, i):
    """Length of a class-4 instruction at offset i, or None."""
    if (text[i] & 0x07) != 0x04 or i + 1 >= len(text):
        return None
    # NOT masked with 0x3f, though byte[2]'s top two bits are destination bits
    # here as everywhere else (see Insn.reg_ext) and CLASS4_LEN is therefore
    # keyed on two bits that are not part of the mode. A class-4 move whose
    # destination is 32 or above is an unknown form to this table and stalls.
    # Masking would resolve it -- it frames 22 more of the 160 high-pressure
    # probe streams -- and it also lets the decoder consume 114 more bytes of
    # the 200 random bodies in noisefloor.py, because it quadruples the byte[2]
    # alphabet class 4 accepts. That trade is left unmade here: the entry
    # special-register read, which is where this actually bites, is recognised
    # by _is_preamble instead, and that costs nothing.
    n = CLASS4_LEN.get(text[i + 2] & ~0x20) if i + 3 < len(text) else None
    if n is not None:
        return n
    if not (text[i + 1] & 0x80):
        # byte[1] bit 7 clear is the TWO-byte short immediate, whose whole
        # payload is the 7-bit literal in byte[1]. `out[idx] = 1u` is `0c 01`
        # and `(ushort)127` is `14 7f`, each a body of exactly one instruction
        # between the loads and the store, so the byte count IS the length,
        # and the boundary is exact: 0x7f is two bytes and 0x80 is eight.
        #
        # It is consulted AFTER the byte[2] mode table, not before, because
        # byte[1] bit 7 alone does not separate the two. scan_prefix carries
        # `44 03 00 30 02 00` -- byte[1]=0x03, bit 7 clear, byte[2]=0x00 --
        # which is the measured six-byte mode, and splitting it two/four
        # leaves `00 30 02 00`, a form led by 0x00. 0x00 leading an
        # instruction is a separately measured negative (see classify): every
        # 0x00 in these binaries is interior. On a two-byte form byte[2]
        # belongs to the NEXT instruction, so this ordering is a discriminator
        # of convenience rather than a claim about the encoding, and it is
        # recorded as such.
        return 2
    return None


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

        class 0x2 (compare family)  -> 6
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
    c = ctrl_form(text, i)
    if c is not None:
        return c[0]
    n = imm_form(text, i)
    if n is not None:
        return n
    n = class6_len(text, i)
    if n is not None:
        return n
    kind, width = classify(text[i])
    if kind == "tex":
        # Fourteen bytes in every witness -- read, sample and gather, at 1D,
        # 2D, 3D and array, at float and half, one to four components. Forced
        # by exact tiling of forty- and forty-eight-byte bodies in which
        # everything else is a four-byte move, a store or the end marker.
        return 14
    if kind == "minmax" and text[i + 2] in CLASS2_FOUR_BYTE:
        # Read from byte[2] alone, before byte[4] -- which at four bytes is the
        # next instruction's byte[0]. Same shape of rule as CLASS3_FOUR_BYTE.
        # `1a 0b 03 c0` and `1a 11 03 25` both sit four bytes ahead of a form
        # whose own length is established, in a loop tail and in Apple's tiled
        # matmul respectively; the extension rule would size them 10 and 12 and
        # neither lands on a boundary.
        return 4
    if kind == "unary" and text[i + 2] in CLASS3_MOV:
        return 4
    if kind == "unary" and text[i + 2] in CLASS3_COPY:
        return 4
    if kind == "unary" and text[i + 2] in CLASS3_FOUR_BYTE_EXACT:
        return 4
    if kind == "unary" and _b2set(text[i + 2], CLASS3_FOUR_BYTE):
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
        # Class 2 covers the two-source min/max at 6, the divergent compare at
        # 6, and the compare-select at 8, 10 and 14 -- three and four operands.
        # The mnemonic follows byte[2]'s low three bits for the same reason;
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
        # Same table, byte[2]'s destination bits removed. FORM_LEN was built
        # from a corpus whose allocator stayed below register 32, so its keys
        # carry whatever those two bits happened to be; the same form with a
        # higher destination is a different key and missed the table entirely.
        # Consulted after the exact key so the entries that do carry a set bit
        # -- 0x9f, 0xa7, 0xaf -- keep the length they were measured at.
        mkey = (text[i] & 0x07, text[i + 2] & 0x3F, text[i + 4] & 0xA0)
        if mkey in FORM_LEN:
            return FORM_LEN[mkey]
        if kind == "unary":
            for flip in (0x08, 0x20, 0x28):
                alt = (text[i] & 0x07, text[i + 2] ^ flip, text[i + 4] & 0xA0)
                if alt in FORM_LEN:
                    return FORM_LEN[alt]
            lk = (text[i + 2] & CLASS3_ID_MASK, text[i + 4] & 0xA0)
            if lk in CLASS3_LOGIC_LEN:
                return CLASS3_LOGIC_LEN[lk]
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
            if (b2 & 0x07) in (2, 4, 6):
                # 2 joins 4 and 6 -- the whole EVEN half of the low three bits
                # is the family where byte[4] is an operand/predicate selector
                # rather than the extension flags, and the form is six bytes.
                #
                # byte[2] & 7 == 2 is the divergent COMPARE: `if (a > b)` emits
                # `0a 03 3a 05 02 c0`, `if (a < b)` the same with byte[4]=0x03,
                # and an integer compare byte[4]=0x06 -- six bytes in each,
                # framed exactly by the four-byte mask push that follows and
                # the load before it. Under the extension rule byte[4]=0x02
                # would predict ten, which swallowed the push and is what
                # stalled every branching shader. byte[2] 0x22, 0x32 and 0x3a
                # are all measured at six; 0x23, 0x25 and 0x3b -- the ODD
                # values -- are ten, so the parity is doing the work.
                #
                # Safe against the established corpus by construction: no
                # class-2 instruction anywhere in the 534 shaders presents
                # byte[2] & 7 == 2.
                return 6
            if b4 & 0x02:
                return 10
            return 6 + 2 * (b4 & 1)
        # Class 3 follows the same extension structure as class 2 and as
        # arithmetic: a six-byte base, +2 for byte[4] bit 0 and +4 for bit 1.
        # Used only where the measured table has no entry, exactly as the
        # class-2 fallback is. It is what the shuffle forms want -- the
        # single-instruction body of `simd_shuffle_down(a[idx], 4u)` contains
        # `43 06 2e 9d 02 2a 00 00 00 00` at ten bytes with byte[4]=0x02, and
        # Apple's warp reduction carries `33 06 06 9f 1a 2a 00 00 00 00`, also
        # ten, with byte[4]=0x1a; bit 1 is set in both and bit 0 in neither.
        return 6 + 2 * (text[i + 4] & 1) + 4 * ((text[i + 4] >> 1) & 1)
    if kind == "math":
        if text[i : i + 3] == b"\x07\x04\x54":
            # The threadgroup barrier: `07 04 54 61 09 00`, six bytes, byte for
            # byte identical in every occurrence. Isolated by adding a
            # threadgroup_barrier() to a shader that otherwise decodes -- it
            # appears exactly where the barrier is written, between the
            # threadgroup store and the threadgroup load, and the next byte is
            # a load's 0x67, which frames it at six without any length rule.
            # Apple's own reduce, scan and transpose kernels carry the same six
            # bytes, in each case immediately before a mask push.
            return 6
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
        if i + 7 < len(text) and (text[i + 2], text[i + 7]) in SIMD_LEN:
            return SIMD_LEN[(text[i + 2], text[i + 7])]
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
            f"byte[6]=0x{key[1]:02x}: length not established"
        )
    if kind != "alu":
        raise UnresolvedLength(f"unknown instruction class 0x{text[i] & 0x07:x} at {i}")
    if text[i] == 0x00 and text[i + 1] == 0x00:
        # Four bytes: `00 00 00 00`, `00 00 01 00`, `00 00 02 00`,
        # `00 00 60 00`. byte[0] is 0x00, so both the class nibble and the
        # destination field are zero, and byte[1] -- source 0 -- is zero too;
        # no corpus arithmetic form has byte[0] = 0x00 at all.
        #
        # Pinned in compiled code: `sin(a[idx])` ends
        # `... | 02 01 0b 13 87 04 03 02 20 80 | 00 00 01 00 | store`, and the
        # form before it is class-2 byte[2] = 0x0b, whose ten bytes are a
        # single-instruction body -- `copysign(a[idx], b[idx])` compiles to
        # `02 05 0b 80 9a 00 07 c2 88 00` and nothing else. So the four bytes
        # between it and the store are an instruction, not that form's tail.
        # `round`, `cos`, `atan`, `asin` and six sites in `math_intensive`
        # carry the same word. It agrees with ARITH_FORM_LEN's 0x00, 0x01 and
        # 0x60 entries, which reach three of these four by byte[2] instead.
        return 4
    b2 = text[i + 2]
    if (b2 & 0x9C) == 0x18:
        # The 4-byte form is byte[2] 0x18-0x1b and 0x38-0x3b -- bit 5 is the
        # feeds-ALU flag and bit 0 the opcode's low bit, and neither changes the
        # length. Matching 0x19 exactly missed every chained occurrence; adding
        # only 0x39 then missed 0x38, which the high-register-pressure shapes
        # exposed across eleven streams.
        return 4
    if b2 in ARITH_FORM_LEN:
        return ARITH_FORM_LEN[b2]
    if (b2 & 0x3F) in ARITH_FORM_LEN:
        # As for FORM_LEN above: byte[2]'s top two bits are destination bits,
        # so the same form with a destination of 32 or more keys differently.
        # After the exact lookup, so 0x7a keeps its own measured length.
        return ARITH_FORM_LEN[b2 & 0x3F]
    if b2 in IMMEDIATE_FORMS or (b2 & 0x3F) in IMMEDIATE_FORMS:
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
            f"class 9 arithmetic at {i} with byte[2]=0x{b2:02x}: form not established"
        )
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

    THIS RULE IS INCOMPLETE, and the gap is measured rather than suspected.
    The compact literal is a minifloat whose whole payload is byte[1], swept
    over `a[idx] * K` one build per constant:

        0.125 89   0.25 91   0.5 a1   0.75 a9   1.5 b9   2.0 c1   2.5 c5
        3.0   c9   3.25 cb   4.0 d1   6.0 d9    8.0 e1   16.0 f1

    Bit 7 is set on every one of them, but bits 7 AND 6 only from 2.0 upward,
    so the five below it -- 0x89, 0x91, 0xa1, 0xa9, 0xb9 -- are read as
    registers 0x08, 0x10, 0x20, 0x28 and 0x38. `a[idx] * 0.5f` in a two-buffer
    shader reports a source of register 0x20, which that shader does not have.

    WHAT IT IS NOT. byte[4] bit 7 looked like the marker: it is set on every
    literal build above and clear on the register build `a[idx] * w[idx]`,
    including on the pair whose byte[2] AGREES (`a * -0.5f` and `a * w[idx]`
    are both byte[2] 0x1d and differ there only in byte[4] bit 7). It is
    refuted two-sidedly. Over the shader corpus byte[4] bit 7 is set on 104
    class-0/1 instructions whose byte[1] names a register the stream WROTE,
    104 of 104; on the real binaries, 25 of 30. Adopting it would discard
    those to recover five. Scoped by byte[2] the picture does not improve --
    the scopes where every byte[1] is unwritten hold 1, 2, 1 and 1 witnesses,
    and byte[2] 0x1d with the bit set does not occur in either corpus at all,
    which is precisely the combination the probe needs.

    So a literal below 2.0 is still read as a register here. The five encodings
    are recorded so the next attempt starts from the format rather than from
    the symptom, and no marker is claimed.
    """
    return (field & 0xC0) == 0xC0


# ---------------------------------------------------------------------------
# The modifier tail of a class-9/0 arithmetic instruction.
#
# Saturation, per-source negation and per-source absolute value are not
# scattered through the form: they live in a block that begins immediately
# after the last operand byte and comes in exactly three sizes. Aligning each
# modified build against its unmodified self is what shows it -- every line
# below is one minimal pair against `a[idx] + b[idx]`, whose whole body is
# `09 05 1c 01 00 c0`:
#
#   a + b                    09 05 1c 01 | 00 c0                    size 1
#   -(a) + b                 09 05 1c 01 | 00 c8                    size 1
#   -(a + b)                 09 05 1c 01 01 | 08 02 80              size 3
#   saturate(a + b)          09 05 1c 01 01 | 00 00 82              size 3
#   fabs(a) + b              09 05 1c 01 02 | 00 00 80 02 00        size 5
#   a + fabs(b)              09 05 1c 01 02 | 00 00 80 01 00        size 5
#   fabs(a) + fabs(b)        09 05 1c 01 02 | 00 00 80 03 00        size 5
#   -fabs(a) + b             09 05 1c 01 02 | 08 00 80 02 00        size 5
#   -fabs(a) + -fabs(b)      09 05 1c 01 02 | 08 02 80 03 00        size 5
#   saturate(fabs(a) + b)    09 05 1c 01 02 | 00 00 82 02 00        size 5
#
# so the layout, indexing from the start of the tail:
#
#   [0]  source 1's modifier byte   bit 3 negates it
#   [1]  source 0's modifier byte   bit 1 negates it   (size 3 and 5)
#   [2]  flags                      bit 1 saturates the result
#   [3]  absolute-value mask        bit 0 source 0, bit 1 source 1  (size 5)
#   [4]  zero in all 15 corpus witnesses
#
# The two negate positions are not the arbitrary pair they look: read
# [0] | [1] << 8 as one little-endian halfword and they are bits 3 and 9, six
# apart, which is the same bit of two adjacent six-bit per-source groups.
# [0] bit 1 is that group's bit 1 for source 1, and it is set in exactly the
# nine corpus instructions whose source 1 is a literal (`saturate(a)`,
# `fabs(a)`, `-a` and `-fabs(a)` at half, and `a*2.0 + b`) and no others; it is
# recorded here as an observation and not decoded, because the corresponding
# bit for source 0 falls at [0] bit 7, inside the three bits at the top of that
# byte that no reading here explains.
#
# WHERE THE TAIL STARTS is what makes the block look like several unrelated
# fields when it is one. It begins after the last operand byte, so an fma --
# whose third source is byte[5] and whose byte[6] carries that source's own
# flags -- starts its tail two bytes later than an add or a multiply:
#
#   a*b + c                  09 05 1e 01 81 08 02 | c0                size 1
#   saturate(a*b + c)        09 01 1e 05 82 08 02 | 00 00 82          size 3
#   fma(-fabs(a), b, c)      09 05 1e 01 83 08 02 | 08 00 80 02 00    size 5
#
# and float multiply alone carries two further bytes AFTER the tail, zero in
# every observation, which is why the tail is located from the start and not
# from the end. `saturates` was previously read at byte[7] and scoped to the
# 12-byte form, which is that position for a float multiply and for a plain
# add, and the wrong byte for every fma; `src_modifier_mask` was read at
# byte[8], right for the add and two bytes short for the fma.
#
# Sizes 1, 3 and 5 are the only ones that occur: over the 534-shader corpus
# and the thirteen M4 binaries, every opcode-4/5/6 instruction of six bytes or
# more lands on one of them, and the size-5 witnesses have byte[4] of the tail
# zero 15 times out of 15.
def src1_is_literal(raw):
    """Whether a class-0/1 form's SECOND operand, byte[3], is a literal.

    The modifier tail's byte [0] bit 1 is the marker the comment above records
    as "an observation and not decoded". Decoded now, but only in combination
    with byte[3] bit 7, because the bit ALONE is refuted.

    The refutation, by the test that actually discriminates -- move the
    register allocation and see whether the field follows. Sweeping live
    values from two to seven across `(a+b+..) / (b|1)`, the tail bit is set
    every time and byte[3] runs 0x0c, 0x10, 0x14, 0x18, 0x1c, 0x20, exactly
    tracking the rising allocation. That is a REGISTER, and excluding it on
    the tail bit alone would have thrown away a correct operand on every
    integer division. The same sweep over `sign(a+b+..)` holds byte[3] at 0x81
    while the allocation moves the same distance: that is a literal.

    byte[3] bit 7 is what separates them, and only in the presence of the tail
    bit -- on its own it is the live-after flag on an ordinary register. Over
    the 534-shader corpus the pair selects five instructions, `saturate`,
    `sign` and `fabs`, which is the same family the tail comment names, and it
    selects nothing at all in the thirteen real binaries.

    Reading those five as registers named register 0x00, which nearly every
    stream writes, so they scored as VALID operands while being a false claim
    about a literal. That is the aliasing this repo keeps having to correct
    for, and it is why the invariance sweep rather than the "names something
    written" rate is what settles it.

    THE OTHER OPERAND HAS THE SAME PROBLEM AND IS NOT FIXED HERE. In the same
    division sweep byte[1] holds 0x0d unchanged while byte[3] climbs 0x0c to
    0x20, so on that form byte[1] is the literal and byte[3] the register --
    the reverse of the saturate family. `_immediate` misses it because 0x0d
    has neither top bit set, and the decoder reports both fields as register
    0x0c, which is why `a / (b|1)` still shows a duplicate source. No marker
    for byte[1] is established: bit 7 cannot serve there, since `a * 0.5f`
    carries its literal as 0xa1 with bit 7 set while an ordinary live-after
    register looks the same.
    """
    if len(raw) < 4 or not (raw[3] & 0x80):
        return False
    tail = alu_tail(raw)
    if tail is None or tail[0] >= len(raw):
        return False
    return bool(raw[tail[0]] & 0x02)


def alu_tail(raw):
    """(start, size) of the modifier tail, or None if the form has none.

    None covers the six-byte fma -- `39 07 2e c1 a0 08`, whose byte[3] is a
    literal and whose byte[5] is the third source -- where the tail would start
    past the end of the instruction. Thirteen such forms occur in the corpus
    and none carries a modifier.
    """
    if len(raw) < 6:
        return None
    kind, width = classify(raw[0])
    if kind != "alu":
        return None
    opc = raw[2] & 0x07
    if opc not in (4, 5, 6):
        return None
    start = 7 if opc == 6 else 5
    # The same two bytes insn_len() appends for a float multiply that carries
    # the modifier block. They sit past the tail, not inside it.
    pad = 2 if (opc == 5 and width != "f16" and (raw[4] & 0x02)) else 0
    size = len(raw) - pad - start
    return (start, size) if size in (1, 3, 5) else None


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
        if self.kind == "mov":
            return self.raw[0] >> 3
        return (self.raw[0] >> 3) if self.kind in CLASS_NAMES.values() else None

    @property
    def _reg_ext_byte(self):
        """Index of the byte holding the top register bits, or None.

        Classes 2, 3 and 9 pack three register numbers into fields too narrow
        to hold them: byte[0] gives the destination five bits, and byte[1] and
        byte[3] give each source six plus a type-byte bit. The bits that do
        not fit are collected in ONE byte -- bit 0 for the byte[1] source, bit
        2 for the byte[3] source, bit 4 for the destination -- which sits at
        the end of the BASE form, before any appended modifier block.

        The base is six bytes. Where byte[5] is already an operand the byte
        moves to 7: an fma's third source sits there, and so does the class-2
        compare-select's true value on every form of eight bytes or more.

        A four-byte form has no such byte and neither does the compact
        six-byte fma, whose byte[5] is the third operand with nothing after
        it; both report None rather than read a byte that means something
        else. In 262 witnesses of those two forms the destination never needs
        the bit -- the compiler emits a longer form when it does.

        Class 3 at six bytes is also None. The witnesses there are thin (91,
        over two byte[2] values) and Apple's tiled matmul contradicts them:
        `83 08 05 22 20 81` has byte[5] bit 0 set while byte[1] names register
        8, which that stream writes, and register 136, which it does not.
        """
        if self.kind not in ("alu", "minmax", "unary") or len(self.raw) < 6:
            return None
        if self.kind == "alu":
            p = 7 if (self.raw[2] & 0x07) == 6 else 5
        elif self.kind == "minmax":
            p = 5 if len(self.raw) == 6 else 7
        elif len(self.raw) >= 10:
            p = 5
        else:
            return None
        return p if p < len(self.raw) else None

    @property
    def reg_ext(self):
        """The destination bits byte[0] has no room for: bits 5, 6 and 7.

        byte[0] gives the destination five bits, so the field wraps every 32
        registers -- and the allocator runs well past that. Twenty squares
        `r_i = v_i * v_i`, with v_i stored afterwards so r_i cannot reuse it,
        put twenty distinct destinations in one stream, each named
        independently by the store that reads it: byte[0] repeats after
        sixteen of them while the destinations do not, and byte[2]'s top two
        bits count the wraps exactly. Past 127 a third bit is needed, and it
        is bit 4 of `_reg_ext_byte`.

        Ground truth throughout is the store, never a self-consistency score.
        byte[2]'s two bits are exact on every class measured -- 1115 class-2,
        300 class-3, 269 class-9 and 164 half class-9 instructions, spanning
        destinations 0x00 to 0xbe -- and `_reg_ext_byte` bit 4 is exact on
        every form where that byte is established: 726 six-byte and 283
        twelve-byte class-9 multiplies, 197 eight-byte fmas, 865 six-byte and
        192 ten-byte class-2 forms, 245 ten-byte class-3 forms.

        The mov carries the same two bits in byte[2] and has no extension
        byte. Established against the consumer rather than the store: every
        probe stream opens with an entry special-register read whose result
        the next class-7 instruction takes in slot@41, and over 42 streams at
        four scalar types the extended field matches that slot 42 times
        against 16 for the field alone -- the disagreements being exactly the
        streams whose allocator ran past register 31.
        """
        if len(self.raw) < 3:
            return 0
        if self.kind == "mov":
            return (self.raw[2] >> 6) << 5
        if self.kind not in ("alu", "minmax", "unary"):
            return 0
        ext = (self.raw[2] >> 6) << 5
        p = self._reg_ext_byte
        if p is not None:
            ext |= ((self.raw[p] >> 4) & 1) << 7
        return ext

    @property
    def src_ext(self):
        """(bit 7 of source 0, bit 7 of source 1), or (0, 0) if unestablished.

        The two source fields hold bits 1..6 of a register, so they wrap too,
        at 128 rather than at 32. Bits 0 and 2 of `_reg_ext_byte` are the bits
        that do not fit, alongside bit 4 for the destination.

        Bit 2 is measured directly: a two-operand probe whose operands are
        named by their own loads puts the byte[3] source above 127 in 384 of
        646 class-9 instructions and in 199 of 556 class-2 ones, and the bit
        is set in exactly those and no others.

        Bit 0 is the byte[1] source's, on weaker evidence. Apple's allocator
        kept the byte[1] operand below 128 in every one of those, so the only
        witnesses are the squares probes where both operands are the SAME
        register above 127: six streams, where byte[5] reads 0x35 against 0x10
        when the same form's operands are low -- bits 0 and 2 rising together.
        The position is what the spacing predicts, 0 and 2 for the sources and
        4 for the destination, and it is recorded at that strength.
        """
        p = self._reg_ext_byte
        if p is None:
            return 0, 0
        f = self.raw[p]
        return (f & 1) << 7, ((f >> 2) & 1) << 7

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

        Decoding the field needs byte[0]'s class, because bit 0 is only a tag
        on class 9. There the field is the register with bit 0 set WHEN THE
        DESTINATION IS 32 BITS, so the register is field & ~1; a 16-bit
        destination on the same class carries no tag and the field is the
        register. `& ~1` is right either way -- it strips a tag that is present
        and does nothing to a field that has none -- and `dest_width` reports
        which case it was, so the bit is no longer discarded unrecorded.
        Superseded here: "at f32 the field is the register with bit 0 set",
        stated unconditionally. Two destinations in the corpus have it clear.
        At f16 the field IS the register and may be odd. Applying the f32 rule
        to f16 silently halves the register space.

        Measured against the store's source field across 26 builds spanning
        both widths. Classes 0x7 and 0xf do NOT follow it -- see below.
        """
        f = self.dest_field
        if f is None:
            return None
        w = self.width
        if w == "f16":  # noqa: SIM102
            return f | self.reg_ext
        if self.kind == "minmax":
            if self.raw[2] == 0x05 and len(self.raw) == 6:
                # The condition-combine form -- two already-computed conditions
                # in and one out, always immediately before a mask push -- puts
                # NO general register in byte[0]. byte[0] is 0x82 in every one
                # of eleven witnesses: four in Apple's own matmul, transpose
                # (twice) and tiled_matmul, and seven more compiled here from
                # `if (x >= W || y >= H || x >= Z) return;` and its variants at
                # three, four, five and six conditions. Over those same eleven
                # byte[1] moves across 0x02, 0x04, 0x08 and 0x0b, tracking the
                # producing compare's destination -- so the operand field
                # follows the allocation and this one does not, which is what
                # separates a destination field from a constant.
                #
                # (byte[0] >> 3) reads 0x10 there, and in transpose, matmul and
                # every probe build the shader allocates nothing above 0x0e:
                # the register it names does not exist in those streams, and
                # reporting it is what left the producing compare's result
                # looking unread. What byte[0] does encode here is not
                # established, so this reports None rather than a guess.
                return None
            if len(self.raw) == 4 and self.raw[2] == 0x03:
                # The four-byte class-2 form has NO register destination, and
                # this is established rather than merely unknown.
                #
                # All four bytes are accounted for without one. byte[0] is
                # 0x1a and byte[2] is 0x03 in every instance -- 37 across the
                # 4605-shader compile cache and 5 more in the thirteen
                # binaries, 42/42, spanning shaders whose live range runs to
                # register 0x30 -- so neither byte tracks allocation and the
                # pair is the opcode. That leaves byte[1] and byte[3], which
                # the minimal pair in `srcs` shows are the two operands.
                #
                # Reading byte[0] as a destination the way every other class
                # does gives register 2 unconditionally, and that contradicts
                # the instruction itself: in 6 of the 42, byte[1] is 0x83 --
                # source register 2 with the live-after bit set. An
                # instruction cannot flag a source as still live and overwrite
                # it in the same breath. Dataflow says the same in matmul,
                # where the get_sr mov at 68 writes register 2 and the address
                # arithmetic at 134 reads it, with only this compare in
                # between.
                #
                # What it does write is the branch predicate the `if` ten
                # bytes later consumes, which is not in the general register
                # file `dest` describes -- the same situation as class 6.
                return None
            # byte[2] bit 1 marks 32-bit operands -- float min is 0x1e against
            # half's 0x1c, float select 0x1f against half's 0x1d. At 16 bit the
            # field IS the register and must not be masked even.
            #
            # Masking it always made half `clamp(a,b,c)` decode as one 12-byte
            # instruction whose destination happened to match the store, hiding
            # that it is really max-then-min: the max writes register 3, which
            # only appears if the field is left alone.
            return ((f & ~1) if (self.raw[2] & 0x02) else f) | self.reg_ext
        if self.kind == "mov":
            # byte[0] packs the destination as every other class does and
            # byte[2] BIT 2 carries its low bit, outside byte[0] entirely.
            # Equivalently ((byte[0] >> 4) << 1) | ((byte[2] >> 2) & 1).
            #
            # Established five times over, independently and in agreement:
            # against the store's source field on builds that read eight
            # special registers at once and store each separately (8/8 at 16
            # bit and 8/8 at 32 bit, registers 2..30 and 12..24); against the
            # consumer's slot@41 in nine builds reading three to nine distinct
            # special registers, each multiplied by a distinct literal so the
            # consumer is identifiable from the immediate alone; against the
            # consumer's operand across four `uint2`-taking kernels; against
            # the store for a two-byte immediate (`0c 05` then a store reading
            # register 0); and against the summing chain after two to five
            # chained atomics.
            #
            # byte[0] >> 3 alone collapses distinct destinations onto one:
            # `04 a4 14 06` and `04 a5 10 06` share byte[0] and write
            # registers 1 and 0, and `94 85 14 86` and `94 98 10 a6` are
            # registers 19 and 18, live at the same time. That collapse is why
            # this class previously reported no destination at all on the
            # special-register modes.
            lo = ((self.raw[2] >> 2) & 1) if len(self.raw) > 2 else 0
            return (f & ~1) | lo | self.reg_ext
        if w == "f32" or self.kind == "unary":
            return (f & ~1) | self.reg_ext
        if self.kind == "math":
            if len(self.raw) < 8:
                # A short class-7 form has no destination: byte[3] there is
                # part of the operation, not a register field, and returning it
                # would name a register nothing ever reads. No form with a
                # measured destination is shorter than 8. Corroborated
                # independently: class-7 byte[0] families 0x00, 0x08 and 0x88
                # were derived as CONTROL FLOW by displacement arithmetic, and
                # every short form belongs to one of them.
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
    def mem_space(self):
        """Address space of a memory-class instruction: device or threadgroup."""
        if self.kind not in ("load", "store", "atomic") or len(self.raw) < 2:
            return None
        return "threadgroup" if self.raw[1] & MEM_THREADGROUP else "device"

    @property
    def dest_regs(self):
        """Every register a load writes, or None if the count is not established.

        A vector load moves several consecutive registers and byte[3] names
        only the first, so reading byte[3] alone leaves the rest looking
        written by nothing. The count is in byte[8] -- see MEM_COUNT_CODE --
        and the stride is the register spacing of the operand width, 2 at 32
        bit and 1 at 16.

        None rather than a guess wherever the code is not one of the four
        measured values, so a form outside the sweep claims nothing.
        """
        if self.kind != "load" or len(self.raw) < 9:
            return None
        shift = 3 if self.raw[1] & MEM_THREADGROUP else 1
        n = MEM_COUNT_CODE.get((self.raw[8] >> shift) & 7)
        if n is None:
            return None
        step = 2 if (self.raw[8] >> (shift + 3)) & 1 else 1
        return tuple(self.raw[3] + step * k for k in range(n))

    @property
    def math_imms(self):
        """((slot, value), ...) for class-7/0xf slots holding a literal.

        `()` where the form is covered and every slot is a register, and None
        where the form is outside the rule's scope entirely.
        """
        if self.kind != "math" or len(self.raw) < 7:
            return None
        if (self.raw[0] & 0xF8) in (
            *SIMD_REDUCE_FAM,
            *SIMD_SHUFFLE_FAM,
            SIMD_BALLOT_FAM,
        ):
            return None
        if len(self.raw) not in MATH_SLOT_MODE_LEN:
            return None
        out = []
        for k in range(3 if len(self.raw) >= 12 else 1):
            v = math_slot_imm(self.raw, k)
            if v is not None:
                out.append((41 + 9 * k, v))
        return tuple(out)

    @property
    def atomic_op(self):
        """Atomic operation name, or None.

        The operation is a 4-bit field reading 0x130 | op in both forms: at bit
        1 of the 14-byte device instruction, so byte[12..13] as a little-endian
        word shifted right by one, and at bit 6 of the 12-byte threadgroup
        instruction, so byte[10..11] shifted right by six. Eleven operations
        measured one shader apiece.
        """
        if self.kind != "atomic":
            return None
        if self.raw[1] & MEM_THREADGROUP:
            if len(self.raw) < 12:
                return None
            w = (self.raw[10] | (self.raw[11] << 8)) >> 6
        else:
            if len(self.raw) < 14:
                return None
            w = (self.raw[12] | (self.raw[13] << 8)) >> 1
        if (w & ~0xF) != 0x130:
            return None
        return ATOMIC_OP.get(w & 0xF)

    @property
    def atomic_srcs(self):
        """(value register, address register) of an atomic RMW, or None.

        Two seven-bit fields eight bits apart, at bit 47 and bit 55, each
        naming a register when doubled:

            value    (((byte[6] << 1) | (byte[5] >> 7)) & 0x7f) * 2
            address  (((byte[7] << 1) | (byte[6] >> 7)) & 0x7f) * 2

        Established by load correlation with one buffer per variable, so each
        load's argument-table slot names which variable its destination holds:
        eight shaders sweeping which of eight live values is the operand and
        eight sweeping which is the index, 16/16 on both fields, over registers
        0x00, 0x04, 0x06, 0x08, 0x0a, 0x0e, 0x10 and 0x12. Re-checked on four
        chained atomics in one stream, 4/4 again, and 111/111 naming a written
        register across 182 shaders.

        The RETURNED old value is not in this instruction. It arrives in the
        class-4 instruction that follows, whose byte[0] carries the destination
        in the ordinary (field << 3) | class packing: in streams of two to five
        chained `atomic_fetch_add` calls those destinations are exactly the
        registers the summing chain then reads, 14/14.
        """
        if self.kind != "atomic" or len(self.raw) < 8:
            return None
        if self.raw[1] & MEM_THREADGROUP:
            # The 12-byte threadgroup form does NOT share the layout. Its
            # value operand is byte[5] doubled -- 11/11 across a sweep of
            # which of six live values is the operand, plus the two-operand
            # threadgroup shaders -- and where its address sits is not
            # established: byte[4] doubled matches the two shaders whose index
            # is a bare special register and is contradicted by the ones whose
            # index is computed, so it is reported as unknown rather than
            # guessed.
            return (self.raw[5] & 0x7F) * 2, None
        val = (((self.raw[6] << 1) | (self.raw[5] >> 7)) & 0x7F) * 2
        addr = (((self.raw[7] << 1) | (self.raw[6] >> 7)) & 0x7F) * 2
        return val, addr

    @property
    def mnemonic(self):
        """Mnemonic, or a marked-unknown form.

        The opcode rule (byte[2] & 7) is established for the 6- and 8-byte
        forms. The 4-byte form carries byte[2] == 0x19 in every occurrence
        observed, which masks to 1 and is not one of the three known opcodes --
        so its byte[2] layout is probably NOT the same, and its mnemonic is
        reported as unknown rather than invented.
        """
        if self.kind == "atomic":
            op = self.atomic_op
            sp = "" if self.mem_space == "device" else "tg."
            return f"atomic.{sp}{op}" if op else f"atomic?{self.raw[-2]:#04x}"
        if self.kind in ("load", "store"):
            sp = "" if self.mem_space == "device" else "tg."
            return f"{sp}{self.kind}"
        if self.kind == "mov":
            # Class 4 is a MOV -- it materialises a value into a register and
            # reads none. The value is a 7-bit literal (two-byte form), a
            # 32-bit literal (byte[2] mode 0x0), or a special register
            # (byte[2] mode 0x1).
            if len(self.raw) == 2:
                return f"mov #{self.raw[1]:#04x}"
            if self.raw[2] in (0x10, 0x11, 0x14):
                sr = SR_NAMES.get(self.raw[1])
                return f"get_sr {sr}" if sr else f"get_sr?sel={self.raw[1]:#04x}"
            v = self.immediate
            return f"mov #{v:#010x}" if v is not None else f"mov?b2={self.raw[2]:#04x}"
        if self.kind == "tex":
            # byte[6] separates the forms; the names are the Metal calls that
            # produced them, one build each.
            op = TEX_OPS.get(self.raw[6], f"tex?b6={self.raw[6]:#04x}")
            w = "16" if not (self.raw[1] & 0x80) else "32"
            return f"{op}.{1 + ((self.raw[3] >> 3) & 3)}x{w}"
        if self.kind == "ctrl":
            name = CTRL_FORMS[(self.raw[1], self.raw[2])][1]
            t = self.branch_target
            if t is not None:
                return f"{name} {t}"
            if name == "if":
                p, inv = self.pred_src
                if p == CTRL_LOOP_PRED:
                    return "if loop"
                return f"if {'!' if inv else ''}p{p:#04x}"
            if name == "endif":
                return f"endif {self.pop_count}"
            return name
        if (
            self.kind == "unary"
            and len(self.raw) == 4
            and self.raw[2] in CLASS3_FOUR_BYTE
        ):
            # The genuine 4-byte class-3 form, not a short slice.
            return f"logic4?b2={self.raw[2]:#04x}"
        if self.kind == "unary" and self.raw[2] in CLASS3_MOV:
            return "mov"
        if self.kind == "unary" and self.raw[2] in CLASS3_COPY:
            return "copy"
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
            if self.raw[2] == 0x05 and len(self.raw) == 6:
                # The condition-combine form. byte[4] is 0x20 in every one of
                # the eleven witnesses `dest` records, across shaders whose
                # allocation and whose number of combined conditions both move,
                # so it is not the condition field the other forms carry --
                # 0x20 has none of bits 0..2 set, and reading it as one named
                # every instance "fmax". What it does encode is not
                # established.
                return "cond_combine"
            t = self.cond_byte
            if t is None:
                return f"class2?b2={self.raw[2]:#04x}"
            b2low = self.raw[2] & 0x07
            if b2low in CLASS2_MINMAX_B2LOW:
                name = CLASS2_MINMAX_NAME[t & 0x07]
            elif b2low == CLASS2_CMP_B2LOW:
                name = f"cmp.{CLASS2_REL[t & 0x07]}"
            else:
                name = f"csel.{CLASS2_REL[t & 0x07]}"
            if self.raw[2] not in CLASS2_WIDTH_B2:
                # No measured 16/32 pair for this byte[2]; say nothing about
                # the width rather than inherit the 32 the old name asserted
                # unconditionally.
                return name
            w = "32" if self.raw[2] & 0x02 else "16"
            if b2low not in CLASS2_MINMAX_B2LOW:
                return f"{name}.{w}"
            if not (t & 0x04):
                # Float keeps the bare `fmin`/`fmax` the six-byte form has
                # always reported at 32 bit, which the end-to-end test pins.
                return name if self.raw[2] & 0x02 else f"{name}.f16"
            return name + w
        if self.kind == "math" and (self.raw[0] & 0xF8) in SIMD_SHUFFLE_FAM:
            # (byte[0] bit 7, byte[1] bit 0) is the shuffle mode and byte[1]
            # bit 2 the scope; each name below is the Metal builtin that
            # produced it.
            scope = "simd" if self.raw[1] & 0x04 else "quad"
            mode = {
                (False, False): "shuffle",
                (True, False): "shuffle_xor",
                (False, True): "shuffle_up",
                (True, True): "shuffle_down",
            }[(bool(self.raw[0] & 0x80), bool(self.raw[1] & 0x01))]
            lane = self.raw[6] >> 1
            tag = f"r{lane}" if self.raw[1] & 0x10 else str(lane)
            return f"{scope}_{mode}.{tag}"
        if self.kind == "math" and (self.raw[0] & 0xF8) in SIMD_REDUCE_FAM:
            scope = "simd" if self.raw[0] & 0x08 else "quad"
            hi = bool(self.raw[0] & 0x80)
            op = {
                (0x0, False): "and",
                (0x0, True): "or",
                (0x1, False): "xor",
                (0x1, True): "add",
                (0x2, False): "min.s",
                (0x2, True): "max.s",
                (0x3, False): "min.u",
                (0x3, True): "max.u",
                (0x4, False): "fadd.f16",
                (0x4, True): "fmul.f16",
                (0x5, True): "fmin",
                (0x6, False): "fadd",
                (0x6, True): "fmul",
                (0x7, True): "fmax",
            }.get((self.raw[1] & 0x07, hi))
            if op is None:
                return f"{scope}_reduce?b1={self.raw[1]:#04x},hi={int(hi)}"
            return f"{scope}_{op}"
        if self.kind == "math":
            if self.raw[:3] == b"\x07\x04\x54":
                return BARRIER_NAMES.get(
                    (self.raw[3], self.raw[4]),
                    f"barrier?b3={self.raw[3]:#04x},b4={self.raw[4]:#04x}",
                )
            if len(self.raw) < 9:
                return f"math?b1={self.raw[1]:#04x},b2={self.raw[2]:#04x}"
            if (
                len(self.raw) == 12
                and (self.raw[0] & 0xF8) == MULHI_FAM
                and self.raw[1] == 0x00
                and (self.raw[8] & MULHI_SEL_MASK) == MULHI_SEL
            ):
                # The widening multiply. byte[8] selects it, NOT byte[6] --
                # see the note above MATH_LEN_FAM for why the byte[6] key that
                # invites this reading is an operand.
                return "mulhi"
            # Operation family from byte[0] bit 7 and byte[1]; within the
            # rounding family byte[8] selects the mode. Each name below is the
            # Metal builtin that produced it, so they are observations rather
            # than invented mnemonics.
            fam = (bool(self.raw[0] & 0x80), self.raw[1])
            w = MATH_UNARY_WIDTH.get(bytes(self.raw[6:8]))
            if w is None:
                # A byte[6..7] outside the width marker is a different
                # sub-form -- `1.0/a` is one -- and is not named here.
                return f"math?b1={self.raw[1]:#04x},b6={self.raw[6]:#04x}"
            # f32 keeps the bare name it has always reported, so the half
            # forms ADD names rather than renaming anything.
            #
            # The suffix is free in the grammar, which is worth stating because
            # the opposite looks true. Pinning a rectangle to one width means
            # pinning byte[6] AND byte[7] -- 16 bits, far past the generator's
            # split budget -- so this whole family renders as the generic
            # `math?` there. It already did before the half forms were named:
            # 18 float instructions in the shader corpus were generalised at
            # the commit before this one, for exactly this reason. So the
            # suffix costs no exact grammar name that was not already lost,
            # and `math?` remains an honest generalisation of every name here.
            sfx = "" if w == "f32" else f".{w}"
            if fam == (False, 0x00):
                nm = ROUND_MODE.get(self.raw[8])
                if nm is None:
                    return f"round?sel={self.raw[8]:#04x}"
                return nm + sfx
            nm = {
                (True, 0x01): "rsqrt",
                (True, 0x02): "exp2",
                (False, 0x02): "log2",
            }.get(fam)
            if nm is None:
                return f"math?b1={self.raw[1]:#04x}"
            return nm + sfx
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
    def lane(self):
        """(kind, value) for a cross-lane form's lane operand, or None.

        kind is "imm" or "reg", selected by byte[1] bit 4; value is
        byte[6] >> 1 either way. Located by sweeping a compiler constant:
        simd_shuffle(x, k) puts exactly 2 * k in byte[6] for every k in 0..31
        with byte[7] fixed at 0x2c and no other byte moving, and the same holds
        for simd_shuffle_xor, simd_broadcast, simd_shuffle_up and
        simd_shuffle_down (where it is a delta rather than an index) and for
        all four quad-group forms -- 216 witnesses, no exception. When bit 4 is
        set the same field is a register instead, confirmed against the
        instruction that produced it.
        """
        if self.kind != "math" or len(self.raw) < 7:
            return None
        if (self.raw[0] & 0xF8) not in SIMD_SHUFFLE_FAM:
            return None
        return ("reg" if self.raw[1] & 0x10 else "imm", self.raw[6] >> 1)

    @property
    def immediate(self):
        """The literal a class-4 mov materialises, or None.

        The short form's payload is byte[1] outright. The long form scatters a
        32-bit value over five bytes; MOV_IMM_PIECES is that layout.
        """
        if self.kind != "mov":
            return None
        if len(self.raw) == 2:
            return self.raw[1]
        if len(self.raw) < 8 or (self.raw[2] & ~0x20) != 0x02:
            return None
        v = 0
        pos = 0
        for byte, shift, width in MOV_IMM_PIECES:
            v |= ((self.raw[byte] >> shift) & ((1 << width) - 1)) << pos
            pos += width
        return v

    @property
    def addr_src(self):
        """Register holding the address a load or store uses, or None.

        byte[5] carries the index register in BOTH address spaces, at two
        different scalings, and bit 7 is not the gate it was taken for:

            device       (byte[5] & 0x7f) * 2
            threadgroup   byte[5] >> 1

        The earlier reading scoped the device rule on bit 7 because with the
        bit clear the field appeared to name a written register only 1 time in
        15. That measurement was an artifact of what counted as a writer: with
        the bit clear byte[5] is almost always 0x00 or 0x01, naming registers 0
        and 2, and those are written by the entry special-register read, which
        the scoreboard classifies as "preamble" and never puts in the written
        set. The flip is total -- over 2629 bit-7-clear device accesses in the
        thirteen binaries and the 534-shader corpus the doubled field names a
        written register 7 times if the preamble is ignored and 2629 times if
        it is counted.

        "Names something written" cannot separate 0 and 2 from a coincidence,
        so the scaling is settled by differential compilation instead, on a
        CARDINALITY argument that no aliasing can satisfy. A kernel loads eight
        indices from one buffer and stores through each one:

            uint a_k = p[8*i + k];   o_k[a_k] = k.5f;      k = 0..7

        The compiler vectorises the loads, so the eight indices occupy eight
        consecutive registers whose numbering the LOADS themselves report, and
        the eight stores carry byte[5] = 0x00..0x07. Doubling gives
        0x00,0x02,...,0x0e -- exactly the eight components. Every other
        candidate reading collapses them: byte[5] >> 1 maps the eight distinct
        indices onto four register numbers, which cannot be right whatever the
        allocation is. Checked at four, six and eight indices.

        The threadgroup scaling is the mirror image, established the same way:
        the same sweep reading `t[a_k]` from threadgroup memory carries
        byte[5] = 0x00, 0x04, 0x08, ... 0x1c, and HALVING gives the same eight
        component registers while doubling runs off the end of what the shader
        allocates. Confirmed a second time against a producer whose destination
        is known outright -- kernels with one to four threadgroup buffers index
        them by `thread_index_in_threadgroup`, whose special-register read
        reports destination 0x05, 0x08, 0x0a and 0x0e, and byte[5] of every
        threadgroup access in those builds is 0x0a, 0x10, 0x14 and 0x1c. The
        odd register 0x05 is the useful one: it rules out any reading that
        masks the low bit away. Across the thirteen real binaries the halved
        field names a written register 23 times out of 23, against 7 of 23 for
        the device scaling.

        In conv2d, which computes nine tap addresses in the decoded region,
        each load's byte[5] is 0x82, 0x83, 0x85, 0x87 or 0x88 and the
        immediately preceding class-7 instruction's destination is 4, 6, 10, 14
        or 16 -- nine of nine, with the store making ten. What bit 7 marks is
        not established; it is not length-bearing and it is not the difference
        between a register and a non-register.
        """
        if self.kind not in ("load", "store") or len(self.raw) < 6:
            return None
        if self.mem_space == "threadgroup":
            return self.raw[5] >> 1
        return (self.raw[5] & 0x7F) * 2

    @property
    def ctrl_form_name(self):
        """`br`/`if`/`else`/`endif`/`latch`, or None if this is not control."""
        if self.kind != "ctrl" or len(self.raw) < 3:
            return None
        e = CTRL_FORMS.get((self.raw[1], self.raw[2]))
        return e[1] if e else None

    @property
    def pop_count(self):
        """Mask-stack levels an endif pops, or None on any other form.

        An immediate, not a register: nesting one store inside n `if`s emits
        endif counts that SUM to n for n = 1..5 and never exceed 2 each.
        """
        return self.raw[3] if self.ctrl_form_name == "endif" else None

    @property
    def pred_src(self):
        """(predicate, inverted) a mask push reads, or None.

        Predicates are a register file of their own -- see the mov-collision
        argument beside CTRL_FORMS -- so this is deliberately NOT folded into
        `srcs`, whose numbers are general registers and are compared against
        general destinations. A consumer that merged the two would score a
        predicate valid against whatever general register happened to share
        its number.

        None on every form but the mask push. That includes the loop latch,
        whose byte[3] sits in an operand position and is not understood.
        """
        if self.ctrl_form_name != "if":
            return None
        return (self.raw[3] & PRED_NAME, bool(self.raw[3] & CTRL_PRED_INVERT))

    @property
    def ctrl_srcs(self):
        """General-register operands of a control instruction: there are none.

        () rather than None on every form, and established rather than
        assumed: byte for byte, a branch is three opcode bytes, a six-byte
        signed displacement and a zero; an endif is three opcode bytes, a pop
        count and two zeros; an else is three opcode bytes and the constant
        0x19; a mask push is three opcode bytes and a predicate, which is not
        a general register. The loop latch is the one form with a byte left
        over, and that byte is not in the general namespace either -- it is
        even, and the general source fields of every other class carry an odd
        width tag at 32 bits.
        """
        return () if self.kind == "ctrl" else None

    @property
    def branch_target(self):
        """Absolute offset a branch transfers to, or None.

        Signed little-endian displacement at byte[3], in BYTES, relative to
        this instruction's own first byte. Derived by growing the guarded body
        one instruction at a time and reading the field off the difference; see
        the table beside CTRL_FORMS.
        """
        if self.kind != "ctrl" or len(self.raw) < 10:
            return None
        if CTRL_FORMS.get((self.raw[1], self.raw[2]), (0, ""))[1] != "br":
            return None
        return self.off + int.from_bytes(self.raw[3:9], "little", signed=True)

    @property
    def width(self):
        """Operand width from byte[0]'s low nibble, or None if not established.

        Established for arithmetic only: 0x9 is f32 and 0x0 is f16, the same
        operations either way with the opcode still in byte[2]. What 0x2, 0x7,
        0xb and 0xf encode is not settled -- class 0x2 covers int and
        float alike, distinguished inside the condition byte, so the nibble is
        not purely a width field.
        """
        return classify(self.raw[0])[1] if self.kind == "alu" else None

    @property
    def srcs(self):
        """((selector, live_after), ...) -- selector matches a load's dest.

        FLOAT ONLY, and it refuses rather than guessing at any other width.

        On class 9 a source field is the producing load's destination field
        with bit 0 set (00 -> 01, 04 -> 05) WHEN THAT OPERAND IS 32 BITS. The
        bit is the operand's own tag, not the instruction's: a class-9
        instruction reading a 16-bit register carries the field unchanged, and
        `float(h[idx]) * f[idx]` shows it in a single-instruction body --
        `09 01 1d 04 00 c0`, tagged 0x01 for the float and untagged 0x04 for
        the half. `& 0x7e` is correct in both cases, because a field with no
        tag has bit 0 clear already; `src_widths` reports which case each
        operand was, and carries the measurements.

        On class 0 the field is the destination field UNCHANGED (02 -> 02,
        03 -> 03), and load destinations are spaced consecutively (02, 03, 04)
        rather than by two (00, 04, 06, 08, 0a). So `& 0x7e` is a class-9 rule,
        and applying it to half code yields register names that are plausible
        and wrong -- without raising.

        That is the same hazard class as the nested Mach-O and the 10-byte
        fabs form: it decodes, it looks right, it is not. Hence returning None
        rather than a best effort.
        """
        if self.kind == "ctrl":
            return self.ctrl_srcs
        if self.kind in ("load", "store"):
            # A load reads its address and a store reads its address and the
            # value it writes, so reporting `()` here claimed a memory access
            # has no register operands -- the same false claim the atomic
            # branch below was corrected for, and it is what leaves the
            # register a store consumes looking written-and-never-read.
            #
            # The address register is `addr_src`, established there. The value
            # a store writes is byte[3] raw: 314/314 across the thirteen
            # binaries and both probe corpora, and it is the field the
            # scoreboard already reads separately as the store's source.
            #
            # byte[4] is NOT a second address term and no operand is reported
            # from it. Two threadgroup arrays indexed by the SAME register in
            # one kernel differ in byte[4] (0x08 against 0x0c) while byte[5] is
            # identical, so it tracks the array and not the index; swept over
            # 30 builds crossing one to five buffers with one to three arrays,
            # and with the trailing buffers used or left unread, it is exactly
            # 4 * (used buffers + array ordinal) in every one, while byte[5]
            # moves with the index register independently. Reading it as
            # `byte[4] >> 1` scores 45/46 on threadgroup loads and 27/28 on
            # threadgroup stores for "names a written register" only because
            # 4*slot lands on 2, 4, 6 and 8, which nearly every stream writes;
            # the two-array pair is what breaks that tie.
            a = self.addr_src
            out = [(self.raw[3], False)] if self.kind == "store" else []
            if a is not None:
                out.append((a, False))
            return tuple(out)
        if self.kind == "math":
            if self.raw[:3] == b"\x07\x04\x54":
                # The threadgroup barrier reads no register. Its six bytes are
                # fixed by the Metal memory flag alone: sweeping register
                # pressure from zero to eight extra live values across five
                # flag combinations, 63 witnesses, produced exactly the five
                # bodies in BARRIER_NAMES and not one byte moved with the
                # allocation. So this is `()` -- established that there are
                # none -- and not None. The generic class-7 path above it
                # refused only because the form is shorter than seven bytes.
                return ()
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
            fam = self.raw[0] & 0xF8
            if fam in SIMD_SHUFFLE_FAM:
                # The value being shuffled is slot@41, byte[5] >> 1, as
                # everywhere else in class 7. byte[6] is the LANE field, and it
                # is an immediate unless byte[1] bit 4 says otherwise -- so the
                # generic slot@50 reading must NOT be applied here: it would
                # report lane/2 as a register.
                #
                # The lane field was located by sweeping a compiler constant:
                # for simd_shuffle(x, k) over k = 0..31 byte[6] is exactly
                # 2 * k, byte[7] fixed at 0x2c, every other byte unchanged.
                # 216 witnesses over shuffle / shuffle_xor / broadcast at both
                # scopes and all four scalar types, with no exception. A
                # constant cannot be aliased by a live register, so this is
                # direct evidence rather than "names something written".
                out = [(self.raw[5] >> 1, False)]
                if self.raw[1] & 0x10:
                    out.append((self.raw[6] >> 1, False))
                return tuple(out)
            if fam in SIMD_REDUCE_FAM:
                # One operand. byte[6] is a constant operand-type selector
                # here, not a source: it is 0x14 for a float or integer add
                # both when the reduced value is in register 0 and when it is
                # in register 14, so it does not track allocation.
                return ((self.raw[5] >> 1, False),)
            if fam == SIMD_BALLOT_FAM:
                # 12 bytes, but byte[7..8] are 0xa8 0x89 in every witness --
                # they do not move with the register allocation, so slot@59 is
                # not a source field on this form.
                return ((self.raw[5] >> 1, False),)
            # slot@41 is EIGHT bits, not seven: the slots are nine apart and
            # this one spans bit 41 to bit 48, so it runs into byte[6] bit 0.
            # Measured on class-0xf instructions whose destination byte[3]
            # pairs them with the store that reads it: 24 operands above 127
            # across the two-operand integer forms, every one of them named by
            # the eight-bit reading and none by the seven-bit one, with no
            # instance anywhere of the bit being set while the operand is low.
            #
            # slot@50 is NOT widened, though the same 38-witness argument
            # exists for byte[7] bit 1. Half `1.0/a` compiles to
            # `af 00 56 02 02 04 10 46 30 00`, where that bit is set and the
            # shader allocates nothing above register 4 -- so on some form the
            # bit means something else, and which form is not established.
            # Reading it costs a correct operand there to gain uncertain ones
            # elsewhere.
            out = []
            if math_slot_is_reg(self.raw, 0):
                out.append(((self.raw[5] >> 1) | ((self.raw[6] & 1) << 7), False))
            b6 = self.raw[6]
            # 0x08 in byte[6] is a source, not a selector. Both half `pow`
            # (byte[4]=0x02) and the uint division tail (byte[4]=0x03) close on
            # an instruction whose byte[6] is 0x08 decoding to the register the
            # previous instruction wrote, read by nothing otherwise, so the
            # byte[4] gate this rule first carried was fitting one of the two.
            # 0x02 is likewise a source, not a selector, on byte[2]=0x54:
            # read as the slot@50 field it names a written register 7/7 there,
            # against 1/2 on 0x56, so the exception is scoped to 0x54.
            if (
                b6 < 0x80
                and not (
                    b6 in MATH_SELECTOR_B6 and not (b6 == 0x02 and self.raw[2] == 0x54)
                )
                and math_slot_is_reg(self.raw, 1)
            ):
                out.append((((self.raw[6] >> 2) | ((self.raw[7] & 1) << 6)), False))
            if len(self.raw) >= 12 and math_slot_is_reg(self.raw, 2):
                out.append((((self.raw[7] >> 3) | ((self.raw[8] & 3) << 5)), False))
            return tuple(out)
        if self.kind == "minmax":
            if len(self.raw) == 4 and self.raw[2] == 0x03:
                # The four-byte class-2 form, byte[2] = 0x03: a comparison
                # whose result is folded into the branch predicate. Its two
                # operands are byte[1] and byte[3], in the SAME split field
                # convention as the six-byte forms -- bits 1..6 of the byte are
                # the register -- except that there is no type byte here to
                # carry the low bit, so it reads as `& 0x7e`. byte[1] bit 7 is
                # the live-after flag; byte[3] bit 7 marks an immediate.
                #
                # Direct evidence, from a controlled pair rather than from
                # "names something written". `if (tid.x < n.x && tid.y < n.y)`
                # over `constant uint2& n` compiles to
                #     22 81 25 0f 22 81 05 22 20 80 | 1a 03 03 0d | 82 ...
                # and `if (tid.x < n.y && tid.y < n.x)` -- the same shader with
                # the two components of n exchanged -- to
                #     22 81 25 0d 22 81 05 22 20 80 | 1a 03 03 0f | 82 ...
                # Exactly one byte moves in each compare, and it moves between
                # the two adjacent even registers 0x0e and 0x0c that hold the
                # uint2. Exchanging the two CONDITIONS instead moves byte[1]
                # the same way, and it then names the register the get_sr mov
                # wrote for the other component of the thread position.
                #
                # byte[1] names a register something wrote in 41 of 42
                # instances across the compile cache and the thirteen
                # binaries. byte[3] does so in 1 of 38 -- not because the rule
                # is wrong but because the bound it names is a kernel argument
                # preloaded before the entry offset, so nothing in the decoded
                # region writes it. Counting it would therefore cost five
                # operands on the scoreboard while measuring the prologue
                # rather than the encoding; it is reported here because the
                # minimal pair establishes it, and the cost is recorded.
                out = [(self.raw[1] & 0x7E, bool(self.raw[1] & 0x80))]
                if not (self.raw[3] & 0x80):
                    out.append((self.raw[3] & 0x7E, False))
                return tuple(out)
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
            e0, e1 = self.src_ext
            imm1 = len(self.raw) > 7 and bool(self.raw[7] & 0x02)
            # byte[2] 0x0c and 0x2c -- the half fract family -- put something in
            # byte[3] that is NOT an operand in the register namespace: it
            # tracks allocation, coming out at exactly four times the highest
            # register in use (0x0c, 0x10, 0x14, 0x1c as the expression deepens
            # from two loads to six). Reporting it as a source named registers
            # nothing wrote. What it is has not been established.
            if self.raw[2] in (0x0C, 0x2C):
                imm1 = True
            if self.raw[2] == 0x05 and len(self.raw) == 6:
                # On the condition-combine form byte[1] carries the register in
                # all seven bits, not six plus the type byte's bit 3. Both
                # readings name a written register in every witness, so the
                # aggregate cannot separate them; the producer can. The form is
                # always the third of a fixed triple -- compare, compare,
                # combine -- and byte[1] equals the FIRST compare's destination
                # field exactly, 11 of 11, over 0x02, 0x04, 0x08 and 0x0b.
                #
                # 0x0b is the discriminating witness. In Apple's tiled matmul
                # the first compare is `5a 8f 25 2d 23 81 05 02 20 80`, whose
                # destination field is the odd 0x0b, and the combine that
                # follows is `82 0b 05 02 20 80`. The type-byte reading turns
                # that into 0x0a, which is a register something did write --
                # the tile index -- so it scores as valid while naming the
                # wrong value, and it leaves 0x0b read by nothing.
                out = [(self.raw[1] & 0x7F, bool(self.raw[1] & 0x80))]
            else:
                out = [
                    (
                        (self.raw[1] & 0x7E) | ((t >> 3) & 1) | e0,
                        bool(self.raw[1] & 0x80),
                    )
                ]
            if not imm1:
                # byte[3] holds an immediate on the forms that compare against a
                # constant -- sign(a) is (a > 0) ? 1 : 0 and int abs(a) is
                # (a < 0) ? -a : a -- and byte[7] bit 1 marks it. Reporting an
                # immediate as a register is what made those forms score 0% on
                # "names a written register".
                out.append(
                    (
                        (self.raw[3] & 0x7E) | ((t >> 4) & 1) | e1,
                        bool(self.raw[3] & 0x80),
                    )
                )
            if len(self.raw) >= 14 and not _immediate(self.raw[9]):
                # The 14-byte form has a further source in byte[9]. `half
                # fmod` closes with
                # `12 06 1d 06 83 06 13 00 80 02 00 00 03 00`, where byte[9]
                # is 0x02 -- the register the preceding instruction wrote and
                # then would have had overwritten unread. Reading the form as
                # 10 + 4 instead loses a tiling, so the length is not the
                # thing that is wrong here.
                out.append((self.raw[9] & 0x7F, False))
            if (
                len(self.raw) >= 10
                and self.raw[2] not in CLASS2_ADDR_SELECT
                and not (self.raw[5] & 0x80)
            ):
                # The same byte[5] value slot as the 8-byte form. Excluded on
                # byte[2] 0x07 and 0x1f, the address selects, which read
                # pre-offset buffer pointers: byte[5] names a written register
                # 10/10 on the other byte[2] values and 4/32 on those two.
                out.append((self.raw[5], False))
            if (
                self.raw[2] == 0x1F
                and len(self.raw) > 4
                and (self.raw[4] & 0x80)
                and self.dest is not None
                and self.dest not in [v for v, _ in out]
            ):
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
            if len(self.raw) == 8 and (self.raw[5] & 0x80) and self.raw[2] == 0x1F:
                # Bit 7 is the live-after flag on every other class-2 operand
                # field, and on byte[2]=0x1f it is that here too: byte[5] & 0x7f
                # names a written register 2/2, against 0/2 on 0x29 where it is
                # a genuine constant. Two instances is thin -- it is recorded as
                # such -- but it costs no operand validity and it is what lets
                # the uint division tail read the value the store returns.
                out.append((self.raw[5] & 0x7F, True))
            # NOT ADOPTED: the 8-byte select reading its own destination.
            # The structural argument is reasonable -- a select has two value
            # operands, byte[1] is the comparison operand and byte[5] one
            # value, so the other would have to be the destination, with
            # byte[4] bit 0 choosing sides. `v > 0 ? sqrt(v) : v` shows both
            # settings, and in Apple's branch_heavy the product is named
            # nowhere but byte[0].
            #
            # It was ablated centrally and rejected: it buys zero consistency,
            # and its only measurable effect is two extra operands that are
            # valid by construction, because a destination is written by
            # definition and so can never score invalid. A rule the metric
            # cannot refute, which nonetheless moves the metric, is the exact
            # shape of claim this project rejects. It may well be true; it
            # needs evidence capable of failing.
            if len(self.raw) == 8 and not (self.raw[5] & 0x80):
                # byte[5] is the value taken when the comparison holds, raw and
                # untagged; bit 7 marks it as an immediate instead. Verified on
                # the 8-byte predicated-move forms, where the false value IS the
                # destination -- 42/42 on register cases.
                out.append((self.raw[5], False))
            if (
                len(self.raw) >= 10
                and self.raw[2] in CLASS2_ADDR_SELECT
                and (self.raw[4] & 0x80)
                and not (self.raw[5] & 0x80)
            ):
                # The address selects are excluded from byte[5] and byte[9]
                # below because on those two byte[2] values the pair names
                # buffer pointers set up before the entry offset. byte[4]
                # bit 7 is what separates that population from the ordinary
                # four-operand select, which carries the same byte[2].
                #
                # Differential, not aggregate: `a < b ? c : d` and
                # `a < b ? d : c` -- one shader, one arm exchanged -- compile
                # to `02 01 1f 03 82 04 03 c0 80 06` and
                # `02 01 1f 03 82 06 03 c0 80 04`. byte[5] is the arm taken
                # when the condition holds and byte[9] the other, and they
                # exchange with the source text. The address-select population
                # carries byte[4] = 0x22 or 0x26 in the same shapes, bit 7
                # clear, and its byte[5] does not move with anything the
                # shader says.
                out.append((self.raw[5], False))
                if not (self.raw[9] & 0x80):
                    out.append((self.raw[9], False))
            if (
                len(self.raw) >= 10
                and self.raw[2] in CLASS2_ADDR_SELECT
                and (self.raw[5] & 0x80)
                and not (self.raw[9] & 0x80)
            ):
                # The address selects are TWO populations and byte[5] tells
                # them apart. Where byte[5] carries a register (bit 7 clear,
                # 0x0e in every witness) the form selects between BUFFER
                # POINTERS set up before the entry offset, and byte[9] names
                # one of them -- which is why it measured 0/4 on 0x1f and why
                # it is excluded below. Where byte[5] is 0x80 the form is the
                # correction step that closes an unsigned division, and
                # byte[9] is a register: 14 instances of byte[2]=0x1f at ten
                # bytes split 4 with byte[5]=0x80, every one of which names a
                # written register, and 10 with byte[5]=0x0e, none of which
                # does.
                #
                # Established differentially rather than on that aggregate.
                # `a[x / y] = v` compiled at five register pressures emits
                # `1f 01 54 02 03 00 08 28 17 05` then
                # `02 0d 1f 11 22 80 05 00 80 02`, and Apple's shared reduction
                # the same pair with the quotient one register along --
                # `1f 01 54 04 03 08 0c 28 17 05` then
                # `02 01 1f 02 22 80 05 00 80 04`. byte[9] follows the
                # destination of the instruction before it, 0x02 against 0x04,
                # and without it that destination is written and read by
                # nothing at all.
                out.append((self.raw[9], False))
            if (
                len(self.raw) >= 10
                and self.raw[2] in CLASS2_BYTE9_SRC
                and not (self.raw[9] & 0x80)
            ):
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
        if self.kind == "mov" or self.raw[:3] == b"\x07\x04\x54":
            # A mov reads no register: its payload is an immediate or a
            # special-register selector. A barrier has no operands at all --
            # which is what made its length measurable from a single-
            # instruction body in the first place. Reporting anything here
            # would invent an operand, which is exactly how a class gets
            # "decoded" without being understood.
            return ()
        if self.kind == "unary":
            if self.raw[2] in CLASS3_MOV:
                # A move: byte[1] is part of the literal, not a register.
                return ()
            # SIXTEEN-BIT OPERANDS ARE MISREAD HERE, and the discriminator
            # that would let this refuse them is NOT established.
            #
            # Bit 0 of a source field tags that operand's width, so at 16 bits
            # it is a REGISTER bit and the `& 0x7E` below throws it away. The
            # registers a 16-bit form uses are spaced by one, not two, so that
            # lost bit is exactly what separates neighbours. `short a[idx] &
            # b[idx]` is the demonstration: its loads write r2 and r3, the
            # operation is `13 02 1f 02 08 00 00 80 00 00`, byte[1] and byte[3]
            # are both 0x02, and the rule below reports r2 TWICE for an
            # instruction whose own loads say it reads one of each. The 32-bit
            # build of the same source is `0b 05 1f 01 00 00 00 80 00 00`,
            # whose fields are 0x05 and 0x01: tagged, even, correct.
            #
            # Refusing on "byte[1] bit 0 is clear" was tried and is WRONG. That
            # proxy fires on 32-bit code: Apple's tiled matmul has
            # `83 08 05 22 20 81`, whose byte[1] is 0x08 with bit 0 clear and
            # which names register 8, a register that stream writes -- the very
            # witness _reg_ext_byte above is derived from. Over the thirteen
            # binaries the proxy refused four instructions, and three of them
            # were reading correctly; it raised the operand RATE by dropping
            # five right answers along with two wrong ones, which is the metric
            # moving in the absence of understanding.
            #
            # Reading the field unmasked does not fix it either: on the `short`
            # pair above that still yields r2 twice. Where a 16-bit form's
            # operands sit is simply not established, and neither is a test for
            # being in one, so nothing is refused and the misread stands
            # recorded rather than papered over.
            # The binary logic forms carry a second source in byte[3]; fabs,
            # negate and the shift do not, and byte[3] there names a register
            # nothing wrote. The earlier reading of that -- byte[3] is a
            # written register 100% of the time on 0x1e, 0x1f, 0x3a, 0x3b,
            # 0x3c, 0x3e and 0x3f, and 0% on 0x0e, 0x0f and 0x2f -- was
            # measured on a corpus in which every logic operand is dead, so it
            # attributed to the FORM what was really a property of byte[2]'s
            # flag bits plus the register/immediate choice. Re-keyed on the
            # form's identity with byte[5] deciding the second operand's kind
            # (see CLASS3_TWO_SRC_ID): byte[3] is a written register 157/157
            # times where byte[5] bit 1 is clear, and dropping the byte[5]
            # condition adds four byte[3] fields on the real binaries, four of
            # which name a register nothing wrote.
            if _c3_two_src(self.raw):
                e0, e1 = self.src_ext
                out = [
                    ((b & 0x7E) | e, bool(b & 0x80))
                    for b, e in ((self.raw[1], e0), (self.raw[3], e1))
                ]
                if len(self.raw) >= 10 and self.raw[2] not in CLASS3_NO_SLOT50:
                    out.append((((self.raw[6] >> 2) | ((self.raw[7] & 1) << 6)), False))
                return tuple(out)
            out = [((self.raw[1] & 0x7E) | self.src_ext[0], bool(self.raw[1] & 0x80))]
            if len(self.raw) >= 10 and self.raw[2] not in CLASS3_NO_SLOT50:
                # Class 3 carries a source in the same slot@50 as class 7:
                # (byte[6] >> 2) | ((byte[7] & 1) << 6). Measured 100% valid on
                # 0x0e, 0x0f, 0x1e, 0x1f, 0x27, 0x2f, 0x3e, 0x3f and 0x9f, and
                # 0% on 0x3a, 0x3b and 0x3c, which put something else there.
                out.append((((self.raw[6] >> 2) | ((self.raw[7] & 1) << 6)), False))
            return tuple(out)
        if self.kind == "atomic":
            # The value and address operands are established -- see
            # atomic_srcs for the derivation -- so reporting () here was a
            # false claim that an atomic reads nothing, and it left the
            # registers holding its operand and its index looking unread by
            # anything. Re-measured against this decoder: 154/154 fields name
            # a register written earlier in the stream over 77 device-form
            # atomics, and, on the sweep that actually discriminates, 18/18
            # name the register holding the variable the source passed --
            # against 3/18 for byte[5] doubled and 0/18 for byte[7] doubled.
            #
            # No live-after flag has been located on either field, so both are
            # reported False rather than guessed.
            pair = self.atomic_srcs
            if pair is None or any(v is None for v in pair):
                # The 12-byte threadgroup form: its address field is not
                # established (see atomic_srcs), and half a layout is not a
                # layout.
                return None
            return tuple((v, False) for v in pair)
        if self.kind != "alu":
            return ()
        w = self.width
        got = self._alu_src_fields()
        if got is None:
            return None
        fields, accumulates = got
        if accumulates:
            # The 4-byte form with opcode 2 accumulates into its destination.
            # In `(a*b) + sqrt(c+d)` the final `09 09 1a 05` writes register 0,
            # where a*b already is: without the implicit read the product is
            # destroyed and its producer looks unread. Scoped to opcode 2 --
            # applying it to every 4-byte form gains nothing further.
            m = 0x7E if w == "f32" else 0x7F
            return tuple(
                [(b & m, bool(b & 0x80)) for b, _ in fields] + [(self.dest, False)]
            )
        if w == "f32":
            # `& 0x7e` strips the operand's own 32-bit tag where the operand
            # carries one and is a no-op where it does not, so the mask is
            # correct at both operand widths -- see `src_widths`, which reports
            # the bit rather than discarding it.
            return tuple(((b & 0x7E) | e, bool(b & 0x80)) for b, e in fields)
        if w == "f16":  # noqa: SIM102
            # At f16 the field IS the register and may be odd, so the f32 mask
            # would corrupt it: 0x03 is register 3, not register 2.
            #
            # The bit-7 live flag is now measured at this width, not assumed
            # from float. `half (a+b)*c * ((a+b)+d)` is
            # `18 05 3c 03 00 c0 | 10 83 35 02 00 20 | ...`: byte[1] of the
            # middle instruction is 0x83, the first half source above 0x7f in
            # any build here, and it names register 3 -- which is what the
            # instruction before it wrote and the instruction after it reads
            # again. byte[2] there is 0x35, whose last-use bit for source 0 is
            # clear, so the two fields agree that the register survives. The
            # mask stays 0x7f: 0x83 & 0x7f is 3, the right register.
            return tuple((b & 0x7F, bool(b & 0x80)) for b, _ in fields)
        return None

    def _alu_src_fields(self):
        """([(field byte, register-extension bit), ...], accumulates), or None.

        The single place a class-9/0 form's operand BYTE POSITIONS are chosen.
        `srcs` and `src_widths` both read it, so a source can never be present
        in one and absent from the other -- which matters because the encoder
        pairs them positionally to place each operand's tag bit.
        """
        if self.kind != "alu" or len(self.raw) < 4:
            return None
        if len(self.raw) == 4 and (self.raw[2] & 0x07) == 2 and self.dest is not None:
            return [
                (b, 0) for b in (self.raw[1], self.raw[3]) if not _immediate(b)
            ], True
        e0, e1 = self.src_ext
        fields = [(self.raw[1], e0)]
        if not src1_is_literal(self.raw):
            # byte[3] holds a literal on the unary-with-constant family --
            # saturate, sign, fabs -- and reading it as a register named
            # register 0x00. See src1_is_literal for the sweep that separates
            # that from the integer division, where byte[3] IS a register and
            # the tail bit is set just the same.
            fields.append((self.raw[3], e1))
        if (
            self.raw[2] == 0x10
            and (self.raw[4] & 0x02)
            and len(self.raw) > 7
            and not _immediate(self.raw[7])
        ):
            # byte[2] == 0x10 with byte[4]'s bit-1 extension carries a third
            # source in byte[7]. `half (a*b) + sign(c+d)` closes with
            # `80 05 10 03 1e 02 81 04 00 20`, and byte[7] is 0x04 -- the
            # register the preceding min wrote, read by nothing otherwise.
            # `float sign(a)` isolates the same shape at byte[2] == 0x09
            # without the extension and needs no third source, which is what
            # keeps this scoped: byte[7] as a third source on every extended
            # arithmetic form wins the same stream but costs nine valid
            # operands, and here it costs none.
            fields.append((self.raw[7], 0))
        return [(b, e) for b, e in fields if not _immediate(b)], False

    @property
    def src_widths(self):
        """Each source operand's own DATA WIDTH, parallel to `srcs`, or None.

        Bit 0 of an arithmetic operand field is that OPERAND's 32-bit tag, not
        the instruction's. byte[0]'s class bit says what the operation is; each
        field says what its own operand is, and the two can disagree -- a
        class-9 instruction may read a 16-bit register, and then its field
        carries no tag and is the register unchanged.

        This is the field `dest` and `srcs` mask away. They are right to: at 32
        bits the register is even, so `& 0x7e` strips a tag that is there and
        does nothing to a field that has none. But masking it made the rule
        untestable, and stated as "at f32 the field is the register with bit 0
        set" it was simply false -- 18 fields across the corpus and the
        thirteen binaries have it clear.

        Established three ways, and the last two can fail:

        * SINGLE-INSTRUCTION BODY, which is the strongest evidence here.
          `float(h0[idx]) * f0[idx]` over a half buffer and a float buffer
          compiles to one arithmetic instruction, `09 01 1d 04 00 c0`. Its two
          loads differ only in the access-width byte the memory class already
          carries -- 0x46 at 32 bits for f0, 0x44 at 16 for h0 -- and the
          operand fields differ the same way: 0x01 for the float in register 0,
          TAGGED, and 0x04 for the half in register 4, UNTAGGED. The same pair
          with `+` gives `09 01 1c 04 00 c0`. One instruction, one difference,
          no allocation to argue about.

        * The producing load says the same, 517/517. Over the corpus and the
          thirteen binaries, every class-9 source field whose register was last
          written by a load was checked against that load's own access width:
          511 tagged fields read a 32-bit load and 6 untagged fields read a
          16-bit one, with no disagreement in either direction. The load's
          width byte is derived separately from anything here, so this could
          have come out mixed and did not.

        * The consuming store says the same, 132/132. For a final arithmetic
          instruction whose result a store reads, the DESTINATION field's bit 0
          matches the store's own 32/16-bit register-stride bit: 130 tagged to
          a 32-bit store, 2 untagged to a 16-bit store. See `dest_width`.

        And it settles the other candidate: bit 0 is NOT part of the register
        number. If it were, the 895 odd class-9 source fields would name odd
        registers, and the register each one names is fixed independently by
        the load that wrote it -- even in all 511 cases. Directly, too: in
        `uint a/b` the fma `19 03 3e 0d 80 10` and the fadd `19 03 2c 0c 00 02`
        that follows it read the same value, as 0x0d and as 0x0c.

        f16 is reported as f16 throughout: at that width bit 0 is the
        register's own low bit and there is no tag to read.
        """
        got = self._alu_src_fields()
        if got is None:
            return None
        fields, accumulates = got
        f32 = self.width == "f32"
        out = ["f32" if (f32 and b & 1) else "f16" for b, _ in fields]
        if accumulates:
            out.append(self.dest_width)
        return tuple(out)

    @property
    def dest_width(self):
        """The destination operand's own data width, or None.

        The destination field carries the same per-operand tag its sources do
        -- see `src_widths` for the derivation. Measured against the store that
        reads the result, whose 32/16-bit register-stride bit is an
        independently derived field: 130 tagged destinations feed a 32-bit
        store and 2 untagged ones feed a 16-bit store, 132/132 with no
        disagreement, over both byte[0] classes.

        Both untagged witnesses are half shaders whose transcendental helpers
        Apple compiles as class-9 work on 16-bit registers -- `half sqrt`
        closes with `11 03 19 04` and `half fmod` with `11 03 38 04`, byte[0]
        carrying the class bit for 32-bit arithmetic and a destination field
        that is register 2 with no tag on it.

        NOT established: a 16-bit destination at an ODD register inside a
        class-9 instruction. There is no witness, and `dest` would drop the low
        bit if there were one, so this reports what the two observed
        populations support and no more.
        """
        if self.kind != "alu":
            return None
        f = self.dest_field
        if f is None:
            return None
        return "f32" if (self.width == "f32" and f & 1) else "f16"

    @property
    def last_use(self):
        """Per-source "this read is the register's last", or ().

        byte[2] bits 3 and 4 for sources 0 and 1, byte[4] bit 7 for an fma's
        third source. The flag is the complement of the live-after bit the
        operand field itself carries, and the two were measured against each
        other rather than assumed: in `(a+b)*c * ((a+b)+d)` the middle
        instruction is `09 85 35 01 00 20`, where byte[1] is 0x85 -- register
        4 with bit 7 set, the sum still needed by the instruction after -- and
        byte[2] is 0x35, whose bit 3 is CLEAR. Every other instruction in that
        stream has bit 3 set and bit 7 clear.

        The pair is complementary, not redundant, and it is not an identity
        the decoder may lean on: across the thirteen M4 binaries the two
        disagree for source 0 in 4 of 39 arithmetic instructions and for
        source 1 in 17 of 39, so neither field can be derived from the other.
        Both are reported.

        The same two bits carry the same two flags on CLASS 3, measured the
        same way and directly: holding `int a^b` fixed and changing only
        whether each operand is stored alongside the result walks byte[2]
        through 0x1e, 0x0e, 0x16 and 0x06 -- bit 3 clear exactly when byte[1]'s
        register is read again, bit 4 exactly when byte[3]'s is. A 4-way sweep
        over and, or, xor, nand, nor, xnor and both andnot orientations, at
        int, uint, short and ushort, moves these two bits and nothing else.
        One-source forms -- `~a`, float fabs, negate, -fabs -- move bit 3 and
        hold bit 4 clear, which is what an absent second operand should do.
        Reported only at ten bytes, the length every one of those witnesses
        has; the 4-byte class-3 forms were never swept this way.
        """
        if self.kind == "unary":
            if len(self.raw) < 10:
                return ()
            return (bool(self.raw[2] & 0x08), bool(self.raw[2] & 0x10))
        if self.kind != "alu":
            return ()
        out = [bool(self.raw[2] & 0x08), bool(self.raw[2] & 0x10)]
        t = self.third_last_use
        if t is not None:
            out.append(t)
        return tuple(out)

    @property
    def feeds_alu(self):
        """byte[2] bit 5: the result is consumed by an instruction, not stored.

        Class 3 carries it in the same bit, on the same evidence shape:
        `out = a & b` is `0b 05 1f 01 00 00 00 80 00 00` and
        `out = (a & b) + c` is `0b 09 3f 01 00 00 00 80 00 00`, one bit apart,
        and `a ^ b` against `(a ^ b) + c` moves 0x1e to 0x3e the same way.

        Reported for class 3 only where a second REGISTER source is present.
        The immediate forms do not follow it -- `out = a & 7` and
        `out = (a & 7) + c` are both `0b 01 0f 87 10 02 00 80 00 00`, bit 5
        clear in each, with the difference appearing in the CONSUMER's byte[7]
        (0x88 against the register form's 0xa8) instead. Whatever bit 5 selects
        on those, it is not this, and it is left unreported rather than guessed.
        """
        if self.kind == "unary":
            # Not established for class-3 opcode 7, the variable shift: bit 5
            # is set there whether or not the result feeds another instruction --
            # `a << (b & 7)`, whose result goes straight to a store, and
            # `(a << (b & 3)) + c`, whose result feeds an add, both carry it. So
            # on that opcode the bit means something else, and saying so is
            # better than reporting a flag that is wrong twelve times.
            # Also unestablished on the immediate forms, which byte[5] bit 1
            # marks: `4b 81 36 ff 12 02 ...` in bitwise_ops carries bit 5 set
            # while its result goes straight to a store. Same conclusion as
            # the shift, reached from the other direction.
            if self.kind == "unary" and (
                (self.raw[2] & 0x07) == 7
                or (len(self.raw) > 5 and (self.raw[5] & 0x02))
            ):
                return None
            return bool(self.raw[2] & 0x20) if _c3_two_src(self.raw) else False
        return bool(self.raw[2] & 0x20) if self.kind == "alu" else False

    @property
    def third_src(self):
        """Third source of an FMA, or None.

        byte[5] carries the RAW register field -- no bit-0 tag, unlike the two
        6-byte-form sources. Established 12/12 across a systematic sweep, in
        every case naming a register a load or an earlier ALU actually wrote.

        Bit 7 is the live-after flag, exactly as it is on byte[1] and byte[3],
        and it has to be masked off: `fma(a,b,c) * (c + d)` compiles to
        `09 01 3e 09 01 84 02 c0` followed by the add that reads c again, and
        reading byte[5] whole names register 0x84. The register is 0x04, and
        the same sweep that fixes it fixes the reader set realcov builds --
        c looked unread, so the load that produced it looked dead.

        The mask is 0x7f rather than 0x7e at both widths: this field is the
        destination field unchanged, with no width tag in bit 0.
        """
        # Any fma, not only the 8-byte one. Once the base length was corrected
        # to 6 the short fmas stopped reporting a third operand, and the
        # instruction feeding them looked as though nothing read its result.
        if self.kind != "alu" or len(self.raw) < 6:
            return None
        if (self.raw[2] & 0x07) != 6:
            return None
        return None if _immediate(self.raw[5]) else self.raw[5] & 0x7F

    @property
    def third_live_after(self):
        """byte[5] bit 7 -- an fma's third source is read again later."""
        if self.kind != "alu" or len(self.raw) < 6 or (self.raw[2] & 0x07) != 6:
            return None
        return None if _immediate(self.raw[5]) else bool(self.raw[5] & 0x80)

    @property
    def third_last_use(self):
        """byte[4] bit 7 -- an fma's third source dies here.

        Minimal pair: `a*b + c` is `09 05 1e 01 81 08 02 c0` and
        `fma(a,b,c) * (c + d)`, where the same c is read again, is
        `09 01 3e 09 01 84 02 c0` -- byte[4] loses bit 7 exactly as byte[5]
        gains it.

        Measured against that complement over the corpus and the thirteen M4
        binaries: of 132 fma instructions, 130 set exactly one of the two and
        none sets both. The two that set neither are `29 83 36 05 21 0c 02 00`
        and `09 85 26 0b 21 0e 02 c2`, and both carry byte[4] bit 5, which
        nothing here explains -- so that bit gates the claim rather than being
        decoded through.
        """
        if self.kind != "alu" or len(self.raw) < 6 or (self.raw[2] & 0x07) != 6:
            return None
        if self.raw[4] & 0x20:
            return None
        return bool(self.raw[4] & 0x80)

    @property
    def negate_third(self):
        """byte[4] bit 4 negates an fma's third operand.

        Clean minimal pair: (a*b)+c has byte[4]=81, (a*b)-c has 91, and the
        same single bit separates (a*b)+(c-d) from (a*b)-(c-d). Also 81 -> 91
        between `fma(a,b,c)` and `fma(a,b,-(c))`, and 89 -> 99 with fabs on
        the same operand, so it is independent of bit 3.

        Scoped to the opcode rather than to eight bytes: `-fma(fabs(a),b,c)`
        is twelve bytes, `09 01 1e 05 93 08 02 08 00 80 01 00`, and carries it
        at the same position.
        """
        if self.kind != "alu" or len(self.raw) < 6 or (self.raw[2] & 0x07) != 6:
            return None
        return bool(self.raw[4] & 0x10)

    @property
    def abs_third(self):
        """byte[4] bit 3 takes the absolute value of an fma's third operand.

        `fma(a,b,c)` is byte[4]=0x81 and `fma(a,b,fabs(c))` is 0x89; adding the
        negate on top gives 0x99, and neither bit moves the instruction's
        length. The two sources in bytes 1 and 3 carry their absolute value in
        the modifier tail instead (see `src_abs`) -- the third operand does not
        appear there at all, which is what separates the two fields rather
        than merging them.
        """
        if self.kind != "alu" or len(self.raw) < 6 or (self.raw[2] & 0x07) != 6:
            return None
        return bool(self.raw[4] & 0x08)

    @property
    def cond_byte(self):
        """The class-2 condition byte, or None if this form has no reachable one.

        byte[4] at six bytes, byte[6] at eight and above. Not a guess: `srcs`
        already reads the two compared operands' low bits from exactly this
        byte at exactly these offsets, established there by sweeping a compiler
        constant, and the condition sits in the same byte's low three bits.

        The mnemonic used to read byte[4] at every length. On an eight- or
        ten-byte form byte[4] is the extension-and-flag byte -- 0x81, 0x82,
        0x86, 0x22 -- so `a < b ? c : d` at float, whose byte[4] is 0x82, was
        reported as `fmax` on the strength of bit 0 being clear. Across the
        thirteen M4 binaries that mis-read every one of the 74 class-2
        instructions at eight and ten bytes.
        """
        if self.kind != "minmax":
            return None
        if len(self.raw) == 6:
            return self.raw[4]
        if len(self.raw) >= 8:
            return self.raw[6]
        return None

    @property
    def cond_invert(self):
        """byte[4] bit 0 -- the condition byte's test is used negated, or None.

        Sits on top of `cond_byte` on the class-2 SELECT forms, the ones whose
        byte[4] has bit 7 set. Swept as four scalar types crossed with the six
        relational operators, `select(c, d, a OP b)`, with every other byte
        held fixed:

            int  a >  b   byte[4]=0x81  cond=0x06 sgt
            int  a <= b   byte[4]=0x80  cond=0x06 sgt      -- not greater
            int  a <  b   byte[4]=0x81  cond=0x07 slt
            int  a >= b   byte[4]=0x80  cond=0x07 slt      -- not less
            int  a == b   byte[4]=0x85  cond=0x07
            int  a != b   byte[4]=0x84  cond=0x07

        so four operators are reached from two condition codes, and `!=` from
        `==`, by this one bit. Without it `a > b` and `a <= b` are the same
        instruction to this decoder.

        None off the select forms rather than False: the compare-to-value forms
        carry the same condition byte and have no polarity bit at all --
        `(a >= b) ? 1 : 0` is `... 22 80 07 c0 20 81` against `(a < b) ? 1 : 0`
        `... 22 b0 07 c0 20 80`, which is the two select VALUES exchanging
        places, not a flag moving.
        """
        if self.cond_byte is None or len(self.raw) < 8:
            return None
        return not (self.raw[4] & 0x01) if self.raw[4] & 0x80 else None

    @property
    def cond_or_equal(self):
        """byte[4] bit 2 -- the comparison admits equality, or None.

        The other half of the same 48-build sweep, and it is set on exactly the
        operators that include equality:

            float  a >  b   byte[4]=0x81      float  a >= b   byte[4]=0x85
            float  a <  b   byte[4]=0x81      float  a <= b   byte[4]=0x85
            float  a == b   byte[4]=0x85      float  a != b   byte[4]=0x84

        with the condition byte unchanged inside each pair, so it is this bit
        and not the code that separates `>` from `>=`. Float needs it because
        `>=` is not "not less" once NaN exists; integer reaches `>=` through
        `cond_invert` instead and sets this bit only for `==` and `!=`.

        The compare-to-value forms carry it at the same position, which is
        what makes it one field across both populations rather than a flag of
        the select. They also show that it is not a property of the OPERATOR
        but of the route the compiler took to it: `(a OP b) ? 1 : 0` is byte[4]
        0x22 for float `>` and `<` and 0x26 for float `>=`, `<=`, `==` and
        `!=`, while at int and uint only `==` and `!=` reach 0x26 -- `>=` and
        `<=` stay at 0x22 and exchange the two select values instead, exactly
        as they exchange them on that form rather than setting `cond_invert`.
        """
        if self.cond_byte is None or len(self.raw) < 8:
            return None
        return bool(self.raw[4] & 0x04)

    @property
    def minmax_type(self):
        """(op, signedness, domain) for a min/max, read from `cond_byte`.

            bit 0  min (1) / max (0)
            bit 1  signed (1) / unsigned (0)
            bit 2  integer (1) / float (0)

        Six builds, three types, two operations, fully consistent. Bit 2 is why
        the float pair looked unlike the int pair under an earlier two-bit
        reading of this byte.

        Two corrections since. The byte is byte[4] only on the six-byte form --
        `cond_byte` carries the offset -- and the reading above is scoped to
        the two-source min/max, byte[2] & 7 in {4, 6}. On the compare and
        select forms bits 2:1 take a fourth value, 01, which is the float
        ORDERED COMPARE and has no min/max reading at all: `a < b ? c : d` at
        float carries 0x03 where `min(a, b)` carries 0x01. Reporting that as
        "signed float min" is why this returns None off the min/max forms.
        """
        if self.kind != "minmax":
            return None
        if (self.raw[2] & 0x07) not in CLASS2_MINMAX_B2LOW:
            return None
        t = self.cond_byte
        if t is None:
            return None
        return (
            "min" if t & 0x01 else "max",
            "signed" if t & 0x02 else "unsigned",
            "int" if t & 0x04 else "float",
        )

    @property
    def src_clamp(self):
        """(clamp source 0, clamp source 1) on an add or a multiply, or None.

        byte[4] bits 3 and 4 clamp a SOURCE to [0,1] before the operation --
        the same clamp `saturate` applies to a result, applied on the way in.
        Not a length extension: bits 0 and 1 are, and these three forms are all
        six bytes.

            half  a + b                    10 03 1c 02 00 c0
            half  saturate(a) + b          10 03 1c 02 10 c0
            half  a + saturate(b)          10 03 1c 02 08 c0
            half  saturate(a) + saturate(b) 10 03 1c 02 18 c0

        The loads say which bit is which rather than the source order written:
        a lands in register 2 and b in register 3, and byte[1] is 3 in all four
        -- so bit 4 is the operand in byte[3] and bit 3 the one in byte[1]. The
        conjunction at 0x18 is what makes it two bits and not one field.

        `clamp(a, 0.0h, 1.0h) + b` is byte-identical to `saturate(a) + b`, and
        `min(a, 1.0h) + b` is not -- that one emits a separate class-2 min --
        so it is the [0,1] clamp specifically and not a general min or max.
        Independent of the negate: `saturate(a) - b` is `10 02 1c 03 08 c8`,
        carrying both.

        NOT applicable to an fma, where byte[4] bits 3 and 4 are the third
        operand's absolute value and negate. Reported only for opcodes 4 and 5
        for that reason.

        Reached only at half by this compiler: at float `saturate(a) + b`
        becomes two instructions, a saturating add against a literal and then
        the add. The single float witness in the corpus is inside `half
        pow(a,b)`, `19 03 2d 84 10 20`, and the widths are otherwise clean --
        3 of 289 half instructions carry it, 1 of 304 float.
        """
        if self.kind != "alu" or len(self.raw) < 6:
            return None
        if (self.raw[2] & 0x07) not in (4, 5):
            return None
        return (bool(self.raw[4] & 0x08), bool(self.raw[4] & 0x10))

    @property
    def modifier_tail(self):
        """(start, size) of this instruction's modifier tail, or None."""
        return alu_tail(self.raw) if self.kind == "alu" else None

    @property
    def modifiers(self):
        """Every established per-instruction modifier, as a dict.

        Only keys the form actually establishes appear, so an empty dict means
        "this form carries no modifier", and a missing key means the field is
        not established here -- the same distinction `None` and `()` carry
        elsewhere in this file.
        """
        out = {}
        for name in (
            "saturates",
            "src_negate",
            "src_abs",
            "src_clamp",
            "negate_third",
            "abs_third",
            "third_last_use",
            "cond_invert",
            "cond_or_equal",
        ):
            v = getattr(self, name)
            if v is not None:
                out[name] = v
        lu = self.last_use
        if lu:
            out["last_use"] = lu
        if self.kind == "minmax" and self.cond_byte is not None:
            out["condition"] = CLASS2_REL[self.cond_byte & 0x07]
        if (
            self.kind == "math"
            and len(self.raw) >= 9
            and bytes(self.raw[6:8]) in MATH_UNARY_WIDTH
        ):
            if not (self.raw[0] & 0x80) and self.raw[1] == 0x00:
                out["round_mode"] = ROUND_MODE.get(self.raw[8])
        return out

    @property
    def math_unary_width(self):
        """The operand width of a named class-7 unary form, or None.

        "f32" or "f16", from the byte[6..7] marker. Reported as a semantic
        field so the encoder can place those two bytes without reading them
        back off the instruction. MATH_UNARY_WIDTH holds the evidence.
        """
        if self.kind != "math" or len(self.raw) < 9:
            return None
        return MATH_UNARY_WIDTH.get(bytes(self.raw[6:8]))

    @property
    def saturates(self):
        """Whether the result is clamped to [0,1]: tail byte [2], bit 1.

        Minimal pairs at every opcode and both widths, each one bit apart from
        its unmodified self:

            float  a + b            00 c0  ->  saturate  01 | 00 00 82
            float  a * b            00 c0  ->  saturate  01 | 00 00 82
            float  a * b + c        02 c0  ->  saturate  02 | 00 00 82
            half   a + b            00 c0  ->  saturate  01 | 00 00 82
            float  fabs(a) + b   00 80 02 00 -> saturate 00 82 02 00

        `clamp(x, 0.0f, 1.0f)` and `min(max(x, 0.0f), 1.0f)` compile byte for
        byte to the `saturate(x)` encoding, so all three are one modifier.

        The previous reading, byte[7] of a 12-byte form, is this byte for a
        float multiply and for a plain add and is two bytes short for every
        fma: `saturate(fma(a,b,c))` is `09 01 1e 05 82 08 02 00 00 82`, where
        byte[7] is 0x00 and the flag is at byte[9].

        False at tail size 1 is a claim, not a default: saturation needs the
        flags byte, and it forces the length extension that supplies it in all
        eight witnesses -- `a + b` is six bytes and `saturate(a + b)` is eight.
        """
        t = self.modifier_tail
        if t is None:
            return None
        s, n = t
        return bool(self.raw[s + 2] & 0x02) if n >= 3 else False

    @property
    def src_negate(self):
        """(negate source 0, negate source 1), or None.

        Source 1 is tail byte [0] bit 3, source 0 tail byte [1] bit 1 -- bits 3
        and 9 of the halfword the two make, six apart, one per source.

        Derived one position at a time, with the loads read to say which buffer
        landed in which field rather than assuming the compiler keeps the
        source order written:

            a - b                09 01 1c 05 00 c8      byte[5] bit 3
            -fabs(a) + b         09 05 1c 01 02 08 ...  byte[5] bit 3
            saturate(-(a))       09 01 1c 81 01 02 02 82   byte[6] bit 1
            -(a + b)             09 05 1c 01 01 08 02 80   both
            -fabs(a) + -fabs(b)  09 05 1c 01 02 08 02 80 03 00   both

        `-(a+b)`, `-(a) + -(b)` and `(0.0f-a) + (0.0f-b)` are byte-identical,
        which is what shows the second bit is a source negate and not a negate
        of the result.

        At tail size 1 there is no byte for source 0's group and the compiler
        lengthens the instruction instead: `a + b` stays six bytes when one
        operand is negated and becomes eight when both are. So False there is
        the same kind of claim `saturates` makes.
        """
        t = self.modifier_tail
        if t is None:
            return None
        s, n = t
        return (
            bool(self.raw[s + 1] & 0x02) if n >= 3 else False,
            bool(self.raw[s] & 0x08),
        )

    @property
    def src_abs(self):
        """(abs source 0, abs source 1), or None.

        Tail byte [3]: bit 0 for the source in byte[1], bit 1 for the source in
        byte[3]. Each position established alone and then together, with the
        loads read to fix which is which:

            fabs(a) + b          ... 00 80 02 00
            a + fabs(b)          ... 00 80 01 00
            fabs(a) + fabs(b)    ... 00 80 03 00
            fabs(a) * fabs(b)    ... 00 80 03 00

        The conjunction is what makes it a measurement rather than an
        inference: 03 appears exactly when both operands are modified.

        It is absolute value specifically, not "carries some modifier":
        `-fabs(a) + b` sets this bit AND the negate bit in tail byte [0], and
        `-(a) + b` sets the negate bit with no mask byte present at all.

        Absolute value always forces the five-byte tail, so False at the
        shorter sizes is the same claim as in `saturates`. An fma's third
        operand is not in this mask -- it carries its own bit in byte[4], see
        `abs_third`.
        """
        t = self.modifier_tail
        if t is None:
            return None
        s, n = t
        if n < 5:
            return (False, False)
        return (bool(self.raw[s + 3] & 0x01), bool(self.raw[s + 3] & 0x02))

    @property
    def src_modifier_mask(self):
        """The raw absolute-value mask byte, or None.

        Kept as the byte for callers that want it whole; `src_abs` decodes it.
        Read at the tail rather than at byte[8], which is the same byte for an
        add and two bytes short for an fma.
        """
        t = self.modifier_tail
        if t is None:
            return None
        s, n = t
        return self.raw[s + 3] if n >= 5 else None

    @property
    def negate_src1(self):
        """Whether source 1 is negated -- tail byte [0] bit 3.

        Kept for callers that predate `src_negate`, which reports both sources.
        Now located through the tail: byte[5] is that byte for an add or a
        multiply and is the third SOURCE of an fma, where the flag sits at
        byte[7] instead.
        """
        n = self.src_negate
        return None if n is None else n[1]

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
    if b in (LOAD, STORE):
        if i + 1 >= len(text):
            return
        cands = ((mem_len(text, i), mem_kind(b, text[i + 1])),)
    elif b == IMAGE_WRITE:
        cands = ((16, "imgwrite"),)
    elif b == END:
        cands = ((4, "end"),)
    elif imm_form(text, i) is not None:
        cands = ((imm_form(text, i), "mov"),)
    elif class6_len(text, i) is not None:
        cands = ((class6_len(text, i), "class6"),)
    elif ctrl_form(text, i) is not None:
        cands = ((ctrl_form(text, i)[0], "ctrl"),)
    elif (b & 0x0F) in CLASS_NAMES:
        if i + 4 >= len(text):
            return
        try:
            cands = ((insn_len(text, i), classify(b)[0]),)
        except UnresolvedLength:
            return
    else:
        return  # unrecognised byte: this branch is not a tiling
    for n, k in cands:
        if i + n > len(text):
            continue
        acc.append(Insn(k, i, text[i : i + n]))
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
    if text[i : i + 4].hex() == "1ca01006":  # fixed 4-byte preamble
        pre.append(Insn("preamble", i, text[i : i + 4]))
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
    if _is_preamble(text, i):
        yield Insn("preamble", i, text[i : i + 4])
        i += 4
    while i < len(text):
        b = text[i]
        if b in (LOAD, STORE):
            n, k = mem_len(text, i), mem_kind(b, text[i + 1])
        elif b == IMAGE_WRITE:
            n, k = 16, "imgwrite"
        elif b == END:
            n, k = 4, "end"
        elif imm_form(text, i) is not None:
            n, k = imm_form(text, i), "mov"
        elif class6_len(text, i) is not None:
            n, k = class6_len(text, i), "class6"
        elif ctrl_form(text, i) is not None:
            # Checked BEFORE classify: control instructions carry byte[0] & 7
            # == 7, which classify() reads as the math class, and their byte[1]
            # is not a math sub-opcode.
            n, k = ctrl_form(text, i)[0], "ctrl"
        elif classify(b)[0] is not None:
            n, k = insn_len(text, i), classify(b)[0]
        else:
            raise ValueError(f"unrecognised instruction byte 0x{b:02x} at {i}")
        yield Insn(k, i, text[i : i + n])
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
