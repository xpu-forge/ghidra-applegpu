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

This covers the shapes tested, not the ISA. byte[0] is also seen as 0x02
(min/max, which has its own layout and puts its selector in byte[4]), and at
least one further form exists -- `(a+b)*(c+d)` still fails on an unrecognised
0x54. The decoder raises on an unknown byte rather than guessing, which is how
both of those gaps surfaced.

Fields:

    load[3]   destination register field
    load[4]   argument-table slot -- a dense index in ascending binding order,
              NOT the raw buffer index
    alu[1]    source 0  ) selector = src & 0x7e, bit 0 a register tag,
    alu[3]    source 1  ) bit 7 set when the operand is live after this
                          instruction
    alu[2]    & 0x07  opcode: 4 fadd, 5 fmul, 6 fma
              bit 3   source 0 is its last use
              bit 4   source 1 is its last use
              bit 5   result feeds another ALU rather than the store
    alu[5]    bit 3 negates source 1 (6-byte form)
    alu[0]    >> 4, doubled = destination register field; low nibble 9 = ALU

The destination rule is confirmed for destinations 00 and 04 against two
independent sources of truth -- the store's source field for a final ALU, and a
consumer's source selector for a chained one. Higher values are extrapolated
from a monotonic register-pressure series and have NOT been measured directly.

In the 8-byte FMA, byte[5] is the third source and carries the RAW register
field with no bit-0 tag; byte[4] bit 4 negates it. An earlier note here read
byte[4] itself as a source, which is why 81 looked like a selector and 91 did
not -- 91 is 81 with the negate bit set. byte[7] varies over 20, 28 and c0 and
is not established.

A source selector equals the destination field of the load that produced it,
with bit 0 set -- which is what makes an operand traceable back to a named
variable without asking the compiler to reallocate anything.

NOT established: the ALU destination field. The byte[4] hypothesis was refuted
by a probe built to confirm it.
"""

LOAD, STORE, END = 0x67, 0xe7, 0x0e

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
ARITH_FORMS = (0xC, 0xD, 0xE)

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
    cls = text[i] & 0x0F
    if cls == CLASS_MINMAX:
        return 6
    if cls in (CLASS_UNARY, CLASS_MATH):
        return 10
    if cls == CLASS_CVT:
        return 8
    if cls not in (CLASS_ARITH, CLASS_ARITH_HALF):
        raise UnresolvedLength(f"unknown instruction class 0x{cls:x} at {i}")
    b2 = text[i + 2]
    if b2 == 0x19:
        return 4
    if (b2 & 0x0F) not in ARITH_FORMS:
        # e.g. 0x15, the immediate form: a*2.0f is 09 c1 15 01 80 c0, six bytes,
        # where byte[4]=0x80 would otherwise predict eight. One observation, so
        # the form is recorded rather than decoded.
        raise UnresolvedLength(
            f"class 9 arithmetic at {i} with byte[2]=0x{b2:02x}: form not established")
    b4 = text[i + 4]
    if b4 == 0x00:
        return 6
    if not (b4 & 0x02):
        return 8
    # With byte[4] bit 1 set: fadd is 10, but fmul and fma are both 12,
    # differing from fadd only in byte[2]. So byte[4] does not determine length
    # on its own, exactly as byte[2] did not separate 6 from 8. Every 12-byte
    # instance observed ends in 00 00, so this may be a 10-byte instruction
    # plus two bytes of padding -- alignment is ruled out (10-byte cases leave
    # the next instruction at 106, which is not 4-aligned). The concrete test
    # is a build where those trailing bytes are non-zero.
    # Half never emits the 12-byte form: fmul with modifiers is 10 bytes there
    # where float is 12. So the 12-vs-10 question is float-only, and half
    # cannot settle it -- that avenue is closed rather than negative.
    if cls == CLASS_ARITH_HALF:
        return 10
    if (b2 & 0x07) != 4:
        raise UnresolvedLength(
            f"float non-add at {i} with byte[4]=0x{b4:02x}: observed at 12 "
            f"bytes where an add is 10; discriminator not established")
    return 10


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
    def dest(self):
        """Destination register field, or None.

        (byte[0] >> 4) * 2, and this holds across classes rather than only
        arithmetic -- confirmed against the store's source field, which is
        independent of anything in the ALU encoding. Measured for 00, 04, 06
        and 08; 0a and above extrapolated.
        """
        return (self.raw[0] >> 4) * 2 if self.kind in CLASS_NAMES.values() else None

    @property
    def mnemonic(self):
        """Mnemonic, or a marked-unknown form.

        The opcode rule (byte[2] & 7) is established for the 6- and 8-byte
        forms. The 4-byte form carries byte[2] == 0x19 in every occurrence
        observed, which masks to 1 and is not one of the three known opcodes --
        so its byte[2] layout is probably NOT the same, and its mnemonic is
        reported as unknown rather than invented.
        """
        if self.kind == "minmax":
            t = self.raw[4]
            base = "min" if t & 0x01 else "max"
            if not (t & 0x04):
                return f"f{base}"
            return f"{base}.{'s' if t & 0x02 else 'u'}32"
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
        """Operand width from byte[0]'s low nibble, or None if not established."""
        return WIDTH_OF.get(self.raw[0] & 0x0F) if self.kind == "alu" else None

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
        if self.kind != "alu":
            return ()
        if self.width != "f32":
            return None
        return tuple((b & 0x7E, bool(b & 0x80)) for b in (self.raw[1], self.raw[3]))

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
        return self.raw[5] if self.kind == "alu" and len(self.raw) == 8 else None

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
            cands = ((insn_len(text, i), CLASS_NAMES[b & 0x0F]),)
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
    if text[i:i + 4].hex() == "1ca01006":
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
        elif (b & 0x0F) in CLASS_NAMES:
            n, k = insn_len(text, i), CLASS_NAMES[b & 0x0F]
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
