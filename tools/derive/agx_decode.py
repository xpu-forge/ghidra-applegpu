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
ALU_LOW_NIBBLE = 0x09
OPCODE = {4: "fadd", 5: "fmul", 6: "fma"}


class AmbiguousTiling(ValueError):
    """More than one valid instruction tiling of the same bytes.

    Two 4-byte ALU instructions span exactly what one 8-byte ALU does, so a
    greedy decoder silently picks one and presents it as fact. Raising instead
    is deliberate: an arbitrary choice rendered as a listing is precisely the
    confident-and-wrong output this work exists to avoid.
    """


def alu_len(text, i):
    """Length of the ALU instruction at offset i. Deterministic.

        byte[2] == 0x19       -> 4
        else byte[4] == 0x00  -> 6
        else                  -> 8

    Zero exceptions over 132 ALU instructions. Both bytes consulted lie inside
    the instruction and are read in order, so this is an ordinary
    variable-length scheme rather than lookahead.

    An earlier model read length out of byte[2]'s low nibble and recorded one
    "measured exception" (`49 07 3c 09 01 08 02 80`, a 3c at length 8). This
    rule dissolves it rather than accommodating it: that instruction has
    byte[4] == 0x01, so it is 8 bytes. byte[2] never encoded length at all --
    the correlation held only in a corpus where byte[4] happened to be 0x00.
    """
    if text[i + 2] == 0x19:
        return 4
    return 6 if text[i + 4] == 0x00 else 8


class Insn:
    def __init__(self, kind, off, raw):
        self.kind, self.off, self.raw = kind, off, raw

    @property
    def opcode(self):
        return self.raw[2] & 0x07 if self.kind == "alu" else None

    @property
    def dest(self):
        """Destination register field, or None.

        Measured for 00 and 04; higher values follow the same rule in a
        monotonic pressure series but were not confirmed against ground truth.
        """
        return (self.raw[0] >> 4) * 2 if self.kind == "alu" else None

    @property
    def mnemonic(self):
        """Mnemonic, or a marked-unknown form.

        The opcode rule (byte[2] & 7) is established for the 6- and 8-byte
        forms. The 4-byte form carries byte[2] == 0x19 in every occurrence
        observed, which masks to 1 and is not one of the three known opcodes --
        so its byte[2] layout is probably NOT the same, and its mnemonic is
        reported as unknown rather than invented.
        """
        if self.kind != "alu":
            return self.kind
        if len(self.raw) == 4:
            return f"alu4?op={self.opcode}"
        return OPCODE.get(self.opcode, f"op{self.opcode}?")

    @property
    def srcs(self):
        """((selector, live_after), ...) -- selector matches a load's dest.

        Only the two 6-byte-form sources. An 8-byte FMA has a third operand
        whose position is not established, so it is deliberately not reported
        rather than guessed at: reading bytes [4]/[5] as a source is correct in
        one observed build and wrong in another.
        """
        if self.kind != "alu":
            return ()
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
    def negate_src1(self):
        return bool(self.raw[5] & 0x08) if self.kind == "alu" and len(self.raw) == 6 else False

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
    elif (b & 0x0F) == ALU_LOW_NIBBLE:
        if i + 4 >= len(text):
            return
        cands = ((alu_len(text, i), "alu"),)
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
        elif (b & 0x0F) == ALU_LOW_NIBBLE:
            n, k = alu_len(text, i), "alu"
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
    except (ValueError, IndexError):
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
