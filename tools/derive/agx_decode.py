"""Minimal AGX instruction-stream decoder.

Every field below was established by the probes in this directory --
minimal-pair differential compilation and load correlation against Apple's own
compiler on an M4 Max.

Framing was derived by tiling: the byte stream of shaders whose structure is
known is consumed exactly, with no leftover bytes, across eight builds at three
lengths.

    0x67 / 0xe7   load / store    14 bytes
    xxxx1001      ALU              6 bytes, or 8 when (byte[2] & 0x0f) == 0x0e
    0x0e          end              4 bytes

An ALU instruction is any byte whose LOW NIBBLE is 9; the high nibble is the
destination register. Treating 0x09 and 0x29 as the only two ALU starts is what
made this decoder fail under register pressure -- byte[0] walks 09, 29, 39, 49,
59, 69, and that progression is the destination climbing, not an unknown form.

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

The 8-byte FMA operand layout is NOT established. bytes [4] and [5] behave as a
source in one build and not another (81 masks to a real selector, 91 masks to
0x10 and matches no load), so the third operand's position is open.

A source selector equals the destination field of the load that produced it,
with bit 0 set -- which is what makes an operand traceable back to a named
variable without asking the compiler to reallocate anything.

NOT established: the ALU destination field. The byte[4] hypothesis was refuted
by a probe built to confirm it.
"""

LOAD, STORE, END = 0x67, 0xe7, 0x0e
ALU_LOW_NIBBLE = 0x09
OPCODE = {4: "fadd", 5: "fmul", 6: "fma"}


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
        if self.kind != "alu":
            return self.kind
        return OPCODE.get(self.opcode, f"op{self.opcode}")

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
    def negate_src1(self):
        return bool(self.raw[5] & 0x08) if self.kind == "alu" and len(self.raw) == 6 else False

    def __repr__(self):
        d = "" if self.dest is None else f" ->{self.dest:02x}"
        return f"<{self.mnemonic}@{self.off}{d} {self.raw.hex(' ')}>"


def decode(text, start=64):
    """Yield Insn over the instruction stream. Raises on an unknown byte.

    Raising rather than skipping is deliberate: a decoder that guesses past a
    form it does not know produces a plausible listing of an unknown ISA, which
    is the failure this whole exercise exists to avoid.
    """
    i = start
    if text[i:i + 4].hex() == "1ca01006":       # fixed 4-byte preamble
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
            n, k = (8 if (text[i + 2] & 0x0F) == 0x0E else 6), "alu"
        else:
            raise ValueError(f"unrecognised instruction byte 0x{b:02x} at {i}")
        yield Insn(k, i, text[i:i + n])
        i += n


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
