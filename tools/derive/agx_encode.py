#!/usr/bin/env python3
"""Re-encode a decoded instruction back to bytes.

WHY THIS EXISTS. A decoder can ignore a field forever and nothing notices: an
unread byte costs no score on `realcov`, `coverage` or `simdcov`, because every
one of those measures what the decoder DID say, never what it left out. An
encoder cannot. To put a byte back you must know what every bit in it is, so
re-encoding a decoded instruction and demanding the original bytes turns each
un-modelled bit into a visible, located failure.

That is what this module is for. It is not an assembler for writing new AGX
code -- there is not enough established layout for that, and saying so is the
point.

THE AUDIT BOUNDARY, which is the only thing that makes the result mean
anything. `record()` turns an `Insn` into a dict of DECODED CLAIMS and nothing
else. It reads the semantic properties -- mnemonic, dest, srcs, immediate,
branch_target, minmax_type, and so on -- and it never reads `Insn.raw`. Two
accessors are deliberately excluded:

  * `raw` itself, obviously: encoding from it would round-trip 100% and prove
    nothing at all.
  * `dest_field` and `insn_class`, which are `raw[0] >> 3` and `raw[0] & 0x0f`
    -- raw slices wearing a field's name. Admitting either would make byte[0]
    reconstruct by construction and hide exactly the width-tag question this
    check was here to ask.

    That question is now answered, and the answer is admitted: `dest_width` and
    `src_widths` report the per-operand 32-bit tag in bit 0 of each register
    field, and `_enc_alu` places bit 0 from them instead of asserting a
    constant 1. The distinction from `dest_field` is that this is one bit with
    a MEANING that two independent fields can contradict -- the producing
    load's access width and the consuming store's register stride -- and
    neither does, 517/517 and 132/132. A claim that other fields could falsify
    and do not is evidence; a slice renamed is not. `dest_field` and
    `insn_class` stay excluded: byte[0]'s remaining bits are still placed from
    `dest` and the class, and still have to agree.

Mnemonics that mark themselves unknown -- anything containing `?`, such as
`math?b1=0x00,b6=0xb0` -- are also refused as an encoding source even though
they happen to spell raw byte values out in their text. Reading a byte back out
of a diagnostic string is the same smuggling by another route.

WHAT "ESTABLISHED" MEANS HERE, and where this refuses.

  * `encode(insn)` is STRICT. It returns bytes only when every bit of the
    instruction is placed by an established rule. Any unmodelled bit raises
    `NotEstablished` naming the byte offsets. This is the honest assembler: it
    never emits a byte it cannot justify.

  * `encode_partial(insn)` is the DIAGNOSTIC. It places every bit an
    established rule covers, leaves the rest zero, and returns which is which
    in `Encoding.known`. It still refuses outright on a form the decoder itself
    declares unestablished -- `srcs is None`, which is the project's own signal
    for "not established" -- because half a layout is not a layout.

The distinction `Encoding.known` draws is the useful one. A byte that differs
where the encoder claimed nothing is a field the decoder IGNORES. A byte that
differs where the encoder claimed a value is a field the decoder MISREADS, and
that is a bug rather than a gap.

EVERY CONSTANT PLACED HERE IS ONE THE DECODER ALREADY READS. The encoder may
emit a fixed value only where `agx_decode` dispatches on it (a form key: the
0x67 of a load, the `(byte[1], byte[2])` of a control form, the `06` tail of
the preamble) or where its own derivation records the byte as fixed (the zero
after a branch displacement, the two zeros after an endif's pop count). A byte
that is merely CONSTANT across the corpus is not established by that fact, and
is left unmodelled -- baking in `byte[6] == 0x20` because 2099 loads have it
would manufacture precisely the confidence this project spends its effort
avoiding.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agx_decode as D  # noqa: E402


class NotEstablished(ValueError):
    """Refusal: this form's layout is not established, so no bytes are emitted.

    Raised loudly and never softened into a best-effort encoding. A guessed
    byte that happens to match is indistinguishable from a derived one, and
    would put a false entry into the very work queue this module generates.
    """


class Encoding:
    """A partial encoding: the bytes, which bits are claimed, and why not.

    `data`   bytes, with every unclaimed bit left zero
    `known`  per-byte mask of the bits an established rule placed
    `notes`  {byte index: why the unclaimed bits there are unclaimed}
    `conflicts`  bits two decoder rules claim with DIFFERENT values
    """

    def __init__(self, n):
        self.data = bytearray(n)
        self.known = bytearray(n)
        self.notes = {}
        self.conflicts = []

    def put(self, i, shift, width, value, why):
        """Place `width` bits of `value` at bit `shift` of byte `i`."""
        if i >= len(self.data):
            raise NotEstablished(f"{why}: byte[{i}] is past the end of the form")
        if value is None:
            raise NotEstablished(f"{why}: byte[{i}] field is None")
        # bool is fine here; put() is the single place that turns a decoded
        # field into bits, so it is also the single place that has to decide
        # what an unestablished one means -- and it refuses, above.
        value = int(value)
        if value < 0 or value >> width:
            raise NotEstablished(
                f"{why}: {value:#x} does not fit {width} bits at byte[{i}]"
            )
        mask = (((1 << width) - 1) << shift) & 0xFF
        v = (value << shift) & mask
        clash = self.known[i] & mask
        if clash and (self.data[i] & clash) != (v & clash):
            self.conflicts.append((i, why))
        self.data[i] = (self.data[i] & ~mask & 0xFF) | v
        self.known[i] |= mask

    def note(self, i, text):
        if i < len(self.data):
            self.notes.setdefault(i, text)

    def unmodelled(self):
        """Byte indices with at least one bit no rule placed."""
        return [i for i in range(len(self.data)) if self.known[i] != 0xFF]

    def complete(self):
        return all(k == 0xFF for k in self.known)


# ---------------------------------------------------------------------------
# The decoded record: semantic claims only, no raw bytes.
# ---------------------------------------------------------------------------

# Every property consulted. `raw`, `dest_field` and `insn_class` are absent on
# purpose -- see the module docstring.
_SEMANTIC = (
    "mnemonic",
    "dest",
    "width",
    "dest_width",
    "src_widths",
    "opcode",
    "srcs",
    "third_src",
    "third_live_after",
    "negate_third",
    "negate_src1",
    "saturates",
    "src_modifier_mask",
    "last_use",
    "feeds_alu",
    "minmax_type",
    "lane",
    "immediate",
    "pop_count",
    "pred_src",
    "branch_target",
    "ctrl_form_name",
    "mem_space",
    "atomic_op",
    "atomic_srcs",
    "addr_src",
    "math_imms",
    "dest_regs",
    "math_unary_width",
)


def record(insn):
    """A decoded instruction as a dict of claims, with no bytes in it.

    This is the audit boundary. Anything the encoder can use has to come
    through here, and nothing here is a slice of the instruction word.
    """
    r = {"kind": insn.kind, "off": insn.off, "length": len(insn.raw)}
    for name in _SEMANTIC:
        try:
            r[name] = getattr(insn, name)
        except (IndexError, KeyError, TypeError):
            # A property that indexes past a short form. The decoder makes no
            # claim there, and neither does this.
            r[name] = None
    return r


def _unknown_mnemonic(mn):
    """Whether a mnemonic marks itself as not established."""
    return mn is None or "?" in mn


# ---------------------------------------------------------------------------
# Reverse tables. Each inverts a table agx_decode already reads forwards.
# ---------------------------------------------------------------------------

_SR_REV = {v: k for k, v in D.SR_NAMES.items()}
_ATOMIC_REV = {v: k for k, v in D.ATOMIC_OP.items()}
_BARRIER_REV = {v: k for k, v in D.BARRIER_NAMES.items()}


def _common_bits(values):
    """(mask, value) of the bits every member of `values` agrees on."""
    values = list(values)
    mask = 0xFF
    first = values[0]
    for v in values:
        mask &= ~(v ^ first) & 0xFF
    return mask, first & mask


# A control form NAME does not determine its (byte[1], byte[2]) key: `br` is
# both (0x00, 0x54) and (0x01, 0x54), `else` and `endif` are each two values of
# byte[2] differing in bit 5, and `if` is byte[2] 0x54 or 0x56. So only the
# bits every key for a name agrees on can be placed; the rest are a field the
# decoder collapses.
_CTRL_KEY_BITS = {}
for _b12, (_n, _name) in D.CTRL_FORMS.items():
    _CTRL_KEY_BITS.setdefault(_name, []).append(_b12)
_CTRL_KEY_BITS = {
    name: (_common_bits(k[0] for k in keys), _common_bits(k[1] for k in keys))
    for name, keys in _CTRL_KEY_BITS.items()
}

# Class-4 byte[2] modes that all mean "read a special register". Same problem:
# `get_sr` is 0x10, 0x11 and 0x14, so only their common bits are established.
_GET_SR_MODES = (0x10, 0x11, 0x14)


# ---------------------------------------------------------------------------
# Per-kind layouts.
# ---------------------------------------------------------------------------


def _enc_end(r, e):
    # decode() dispatches on byte[0] alone, but the class-6 comment writes the
    # whole marker down -- "a small function in bytes 0..63 that ends with
    # `0e 00 00 00`" -- which is where the three zeros come from. It is the one
    # form in the ISA whose every bit is on the record.
    e.put(0, 0, 8, D.END, "end marker: decode() dispatches on byte[0] == 0x0e")
    for i in (1, 2, 3):
        e.put(i, 0, 8, 0, "the end marker is written down as `0e 00 00 00`")


def _enc_preamble(r, e):
    # decode() matches bytes 1..3 against PREAMBLE_TAIL, so those three are
    # form key. byte[0] is recorded in agx_decode as explicitly NOT
    # established: 0x1c, 0x0c and 0x2c are observed and enumerating them has
    # failed twice.
    for i, b in enumerate(bytes.fromhex(D.PREAMBLE_TAIL), start=1):
        e.put(i, 0, 8, b, "preamble tail: form key matched by decode()")
    e.note(
        0,
        "byte[0] of the preamble is not established (PREAMBLE_FIRST is "
        "'observed; not exhaustive'). These four bytes are also a class-4 "
        "get_sr, and the preamble path reports neither its destination nor "
        "byte[1]'s special-register selector",
    )


def _enc_mem(r, e):
    kind = r["kind"]
    e.put(
        0,
        0,
        8,
        D.LOAD if kind in ("load", "atomic") else D.STORE,
        "memory class byte[0]: decode() dispatches on the whole byte",
    )
    low = (D.MEM_THREADGROUP if r["mem_space"] == "threadgroup" else 0) | (
        D.MEM_ATOMIC if kind == "atomic" else 0
    )
    e.put(1, 0, 2, low, "byte[1] bits 0-1: address space and atomicity")
    e.note(
        1,
        "byte[1] bits 2-7: described in agx_decode as a one-hot scoreboard "
        "slot, but no property reports it",
    )
    if kind == "atomic":
        return _enc_atomic(r, e)

    srcs = r["srcs"]
    if kind == "store":
        e.put(3, 0, 8, srcs[0][0], "store value register: byte[3] raw, 314/314")
    else:
        e.note(
            3,
            "byte[3] is the load's DESTINATION -- load_map(), resolve_sources() "
            "and shaderbuild.split() all read it as one -- but Insn.dest "
            "returns None for kind 'load', so no decoded claim reaches here",
        )
    a = r["addr_src"]
    if a is not None:
        if r["mem_space"] == "threadgroup":
            e.put(5, 1, 7, a, "threadgroup address register: byte[5] >> 1")
            e.note(5, "byte[5] bit 0 is discarded by the >> 1 scaling")
        else:
            if a & 1:
                raise NotEstablished("device address register is odd; (b5&0x7f)*2")
            e.put(5, 0, 7, a >> 1, "device address register: (byte[5] & 0x7f) * 2")
            e.note(5, "byte[5] bit 7: 'what bit 7 marks is not established'")
    regs = r["dest_regs"]
    if kind == "load" and regs:
        code = {1: 0, 2: 4, 3: 6, 4: 3}.get(len(regs))
        if code is not None:
            sh = 3 if r["mem_space"] == "threadgroup" else 1
            e.put(8, sh, 3, code, "byte[8]: how many registers the load writes")
    e.note(
        4,
        "byte[4] is the argument-table slot, 4 * (used buffers + array "
        "ordinal), derived over 30 builds -- but only load_map() reads it and "
        "no property reports it",
    )
    e.note(
        12,
        "byte[12] is the access-width field (0x42/0x44/0x46/0x48/0x40, 0x66 on "
        "the address-select form; 0x10/0x11/0x12 on a store). Derived and "
        "written down beside IMAGE_WRITE, but no property reports it",
    )
    if r["mem_space"] == "threadgroup":
        e.note(
            9,
            "byte[9] carries the threadgroup byte-offset immediate in the top "
            "eleven bits of the little-endian halfword; recorded in the class "
            "comment, reported by no property",
        )


def _enc_atomic(r, e):
    srcs = r["srcs"]
    if srcs is None or len(srcs) != 2:
        raise NotEstablished("atomic operand layout not established (atomic_srcs)")
    value, addr = srcs[0][0], srcs[1][0]
    if value & 1 or addr & 1:
        raise NotEstablished("atomic operand register is odd; both fields double")
    # Two seven-bit fields at bit 47 and bit 55 of the little-endian word.
    v, a = value >> 1, addr >> 1
    e.put(5, 7, 1, v & 1, "atomic value operand, bit 47")
    e.put(6, 0, 6, v >> 1, "atomic value operand, bits 48-53")
    e.put(6, 7, 1, a & 1, "atomic address operand, bit 55")
    e.put(7, 0, 6, a >> 1, "atomic address operand, bits 56-61")
    e.note(6, "bit 54 sits between the two operand fields and is not modelled")
    e.note(7, "bits 62-63 above the address field are not modelled")
    op = _ATOMIC_REV.get(r["atomic_op"])
    if op is None:
        raise NotEstablished(f"atomic operation {r['atomic_op']!r} has no encoding")
    w = 0x130 | op
    e.put(12, 1, 7, w & 0x7F, "atomic operation, 0x130 | op at bit 1")
    e.put(13, 0, 8, w >> 7, "atomic operation, high bits")
    e.note(12, "byte[12] bit 0 is below the operation field and is not modelled")


def _enc_mov(r, e):
    n, dest = r["length"], r["dest"]
    e.put(0, 0, 3, 0x04, "class 4: imm_form() dispatches on byte[0] & 7")
    if dest is None:
        raise NotEstablished("class-4 destination not established")
    e.put(0, 4, 4, (dest >> 1) & 0x0F, "byte[0] bits 4-7: destination >> 1")
    e.note(
        0,
        "byte[0] bit 3 is the destination field's low bit. `dest` folds it "
        "together with byte[2] bit 2 and the two cannot be separated again",
    )
    if n == 2:
        e.put(1, 0, 7, r["immediate"], "short form: the 7-bit literal is byte[1]")
        e.put(1, 7, 1, 0, "byte[1] bit 7 clear is what selects the two-byte form")
        return
    mn = r["mnemonic"]
    if mn is not None and mn.startswith("get_sr "):
        sel = _SR_REV.get(mn[len("get_sr ") :])
        if sel is None:
            raise NotEstablished(f"special register {mn!r} has no encoding")
        e.put(1, 0, 8, sel, "special-register selector: byte[1]")
        mask, val = _common_bits(_GET_SR_MODES)
        mask &= ~0x20 & 0xFF  # bit 5 is masked off before the mode lookup
        for bit in range(8):
            if mask >> bit & 1:
                e.put(2, bit, 1, val >> bit & 1, "byte[2]: get_sr mode, common bits")
        e.put(2, 2, 1, dest & 1, "byte[2] bit 2 carries the destination's low bit")
        e.put(2, 6, 2, (dest >> 5) & 3, "byte[2] bits 6-7: destination bits 5-6")
        e.note(
            2,
            "byte[2] bit 0 separates modes 0x10 and 0x11, which the decoder "
            "gives one meaning; bit 5 is the feeds-another-instruction flag, "
            "reported for class 9 and not for class 4",
        )
        e.note(3, "byte[3] of a get_sr is not modelled by any rule")
        return
    if _unknown_mnemonic(mn):
        raise NotEstablished(f"class-4 form {mn!r}: byte[2] mode not established")
    imm = r["immediate"]
    if imm is None:
        raise NotEstablished("class-4 literal not established")
    e.put(2, 0, 5, 0x02, "byte[2] mode 0x02: the 32-bit literal form")
    e.put(2, 6, 2, (dest >> 5) & 3, "byte[2] bits 6-7: destination bits 5-6")
    e.note(2, "byte[2] bit 5 is the feeds flag, not reported for class 4")
    pos = 0
    for byte, shift, width in D.MOV_IMM_PIECES:
        e.put(byte, shift, width, (imm >> pos) & ((1 << width) - 1), "32-bit literal")
        pos += width
    for i in (1, 3, 4, 5, 7):
        e.note(i, "bits outside MOV_IMM_PIECES in the literal's scatter")


def _enc_ctrl(r, e):
    name = r["ctrl_form_name"]
    if name is None:
        raise NotEstablished("control form not established")
    e.put(0, 0, 4, 0x0F, "control byte[0]: CTRL_B0 is 0x0f and 0x8f")
    e.put(0, 4, 3, 0, "control byte[0] bits 4-6")
    e.note(0, "byte[0] bit 7 separates 0x0f from 0x8f and is not modelled")
    (m1, v1), (m2, v2) = _CTRL_KEY_BITS[name]
    for idx, (m, v) in ((1, (m1, v1)), (2, (m2, v2))):
        for bit in range(8):
            if m >> bit & 1:
                e.put(idx, bit, 1, v >> bit & 1, f"{name}: form key byte[{idx}]")
        if m != 0xFF:
            e.note(
                idx,
                f"CTRL_FORMS maps several byte[1..2] pairs onto '{name}'; the "
                "bits that separate them are a field with no reported meaning",
            )
    if name == "br":
        t = r["branch_target"]
        if t is None:
            raise NotEstablished("branch displacement not established")
        d = (t - r["off"]) & ((1 << 48) - 1)
        for k in range(6):
            e.put(3 + k, 0, 8, (d >> (8 * k)) & 0xFF, "six-byte signed displacement")
        e.put(9, 0, 8, 0, "the zero after a branch displacement (ctrl_srcs)")
    elif name == "endif":
        e.put(3, 0, 8, r["pop_count"], "endif pop count")
        e.put(4, 0, 8, 0, "the two zeros after an endif's pop count (ctrl_srcs)")
        e.put(5, 0, 8, 0, "the two zeros after an endif's pop count (ctrl_srcs)")
    elif name == "else":
        e.put(3, 0, 8, 0x19, "the constant 0x19 an else carries (ctrl_srcs)")
    elif name == "if":
        p, inv = r["pred_src"]
        e.put(3, 0, 1, p & 1, "predicate name, PRED_NAME bit 0")
        e.put(3, 2, 3, (p >> 2) & 7, "predicate name, PRED_NAME bits 2-4")
        e.put(3, 5, 1, int(inv), "CTRL_PRED_INVERT")
        e.note(
            3,
            "byte[3] bit 1 is 'a modifier rather than part of the name' and "
            "bits 6-7 are outside PRED_NAME; none is reported",
        )
    elif name == "latch":
        e.note(
            3,
            "the loop latch's byte[3] 'sits in an operand position and is not "
            "understood' -- pred_src reports None there rather than a guess",
        )


def _src_field(e, i, reg, live, width, why):
    """A general source operand, in the shared split-field convention.

    `width` is the OPERAND's width, from `src_widths`, not the instruction's.
    It used to be the instruction's, and bit 0 was placed as a constant 1 on
    every class-9 source -- which is where 17 of this module's round-trip
    misreads came from. A class-9 instruction can read a 16-bit register, and
    then the field is the register with no tag on it.
    """
    if width == "f32":
        # A 32-bit operand sits at an even register and the field is that
        # register with bit 0 set, so `srcs` masks with 0x7e and the tag is
        # recoverable from `src_widths`.
        e.put(i, 0, 1, 1, f"{why}: 32-bit operand tag")
        e.put(i, 1, 6, (reg >> 1) & 0x3F, why)
    else:
        e.put(i, 0, 7, reg & 0x7F, why)
    e.put(i, 7, 1, int(live), f"{why}: live-after flag")


def _enc_alu(r, e):
    n, w, dest, op = r["length"], r["width"], r["dest"], r["opcode"]
    if w is None or dest is None:
        raise NotEstablished("class-9/0 destination or width not established")
    e.put(0, 0, 3, 1 if w == "f32" else 0, "byte[0] bits 0-2: class and width")
    # byte[0] bit 3 is the destination field's bit 0, and that bit is the
    # DESTINATION's own 32-bit tag rather than the instruction's -- `dest_width`
    # carries the derivation and the 132/132 that establishes it. Placing a
    # constant 1 here whenever byte[0]'s class bit was set is what made four
    # half-shader instructions round-trip as byte[0] misreads.
    dw = r["dest_width"]
    e.put(
        0,
        3,
        5,
        ((dest | 1) if dw == "f32" else dest) & 0x1F,
        "byte[0] destination field, bits 0-4",
    )
    # byte[2]'s top two bits are destination bits 5-6, so they invert here
    # rather than being left unmodelled -- and `dest` is masked to five bits
    # above for the same reason: that field wraps every 32 registers.
    e.put(2, 6, 2, (dest >> 5) & 3, "byte[2] bits 6-7: destination bits 5-6")

    if n == 4:
        e.note(
            2,
            "the 4-byte form's byte[2] is 0x19 in every witness and masks to "
            "an opcode that is not one of the three known, so 'its byte[2] "
            "layout is probably NOT the same' and it is not modelled",
        )
    else:
        e.put(2, 0, 3, op, "byte[2] bits 0-2: the opcode")
        lu = r["last_use"]
        e.put(2, 3, 1, int(lu[0]), "byte[2] bit 3: last use of source 0")
        e.put(2, 4, 1, int(lu[1]), "byte[2] bit 4: last use of source 1")
        e.put(2, 5, 1, r["feeds_alu"], "byte[2] bit 5: feeds another ALU")

    srcs = list(r["srcs"] or ())
    # `src_widths` is positionally parallel to `srcs` -- the decoder builds both
    # from one field list so they cannot drift -- and gives each operand's own
    # width. Without it every class-9 field was encoded with bit 0 set.
    sw = list(r["src_widths"] or ())
    if len(sw) != len(srcs):
        sw = [w] * len(srcs)
    if n == 4 and op == 2:
        # This form appends its own destination as an implicit third source.
        srcs = srcs[:-1]
        sw = sw[:-1]
    positions = [1, 3]
    if len(srcs) == 3 and n > 4:
        # byte[2] == 0x10 with byte[4]'s bit-1 extension carries a third source
        # in byte[7]; three reported sources on a long form is that shape.
        positions.append(7)
    if len(srcs) == len(positions):
        for i, (reg, live), ow in zip(positions, srcs, sw):
            _src_field(e, i, reg, live, ow, f"byte[{i}] source operand")
    else:
        for i in positions[: 2 if len(srcs) < 2 else len(srcs)]:
            e.note(
                i,
                "one operand is a compact float immediate; `srcs` drops it via "
                "_immediate() without recording WHICH position it held, so "
                "neither operand byte can be placed",
            )

    if n >= 6:
        # insn_len derives the length from byte[4]'s two extension bits, the
        # opcode and the width, so those two bits invert.
        ext = {6: 0, 8: 1, 10: 2, 12: 3, 14: 3}.get(n)
        if n == 12 and op == 5 and w != "f16":
            ext = 2
        if ext is None:
            raise NotEstablished(f"class-9 length {n} is not in the extension rule")
        e.put(4, 0, 2, ext, "byte[4] bits 0-1: the length extension flags")
        if n == 8:
            e.put(4, 4, 1, r["negate_third"], "byte[4] bit 4 negates operand 3")
        e.note(4, "the remaining bits of byte[4] are not modelled")

    if n >= 6 and op == 6 and r["third_src"] is not None:
        # byte[5] is two fields, not one. It used to be placed whole because
        # third_src returned the raw byte including bit 7 -- which was the bug
        # that named a register 0x84. With third_src masked to 0x7f, bit 7 is
        # the third operand's live-after flag and has to be placed from the
        # field that actually models it, or the encoder claims a bit it cannot
        # reconstruct and reports the hardware as disagreeing with itself.
        e.put(5, 0, 7, r["third_src"], "byte[5] bits 0-6: the fma's third source")
        e.put(
            5,
            7,
            1,
            r["third_live_after"],
            "byte[5] bit 7: the third operand is live after this instruction",
        )
    elif n in (6, 10) and r["negate_src1"] is not None:
        e.put(5, 3, 1, r["negate_src1"], "byte[5] bit 3 negates a source")
        e.note(5, "the rest of byte[5] is not modelled")
    elif n >= 6:
        e.note(5, "byte[5] is not modelled on this form")

    if n >= 10:
        e.put(8, 0, 8, r["src_modifier_mask"], "byte[8]: one bit per modified source")
    if n == 12 and r["saturates"] is not None:
        e.put(7, 1, 1, r["saturates"], "byte[7] bit 1: saturating output")
        e.note(7, "the rest of byte[7] is not modelled")
    if n == 8:
        e.note(7, "byte[7] 'varies over 20, 28 and c0 and is not established'")
        e.note(6, "byte[6] of the 8-byte form is not modelled")


def _enc_minmax(r, e):
    n, dest, srcs = r["length"], r["dest"], list(r["srcs"] or ())

    if n == 4:
        # CLASS2_FOUR_BYTE: byte[0] and byte[2] are the opcode, 42/42.
        e.put(0, 0, 8, 0x1A, "the 4-byte class-2 form: byte[0] is the opcode, 42/42")
        e.put(2, 0, 8, 0x03, "the 4-byte class-2 form: byte[2] is the opcode, 42/42")
        if not srcs:
            raise NotEstablished("4-byte class-2 operands not established")
        e.put(1, 1, 6, (srcs[0][0] >> 1) & 0x3F, "byte[1]: operand, bits 1-6")
        e.put(1, 7, 1, int(srcs[0][1]), "byte[1] bit 7: live-after")
        e.note(1, "byte[1] bit 0: 'there is no type byte here to carry the low bit'")
        if len(srcs) > 1:
            e.put(3, 1, 6, (srcs[1][0] >> 1) & 0x3F, "byte[3]: operand, bits 1-6")
            e.put(3, 7, 1, 0, "byte[3] bit 7 clear marks a register, not an immediate")
            e.note(3, "byte[3] bit 0: no type byte carries the low bit")
        else:
            e.put(3, 7, 1, 1, "byte[3] bit 7 marks an immediate")
            e.note(3, "the immediate itself is not reported by any property")
        return

    if n < 6:
        raise NotEstablished(f"class-2 form of {n} bytes has no established layout")

    combine = dest is None and n == 6  # byte[2] == 0x05, the condition combine
    if combine:
        e.put(2, 0, 8, 0x05, "the condition-combine form's byte[2]")
        e.note(
            0,
            "byte[0] is 0x82 in all eleven witnesses but 'what byte[0] does "
            "encode here is not established', so nothing is placed",
        )
    else:
        if dest is None:
            raise NotEstablished("class-2 destination not established")
        e.put(0, 0, 3, 0x02, "byte[0] bits 0-2: class 2")
        e.put(0, 4, 4, (dest >> 1) & 0x0F, "byte[0] bits 4-7: destination >> 1")
        e.put(2, 6, 2, (dest >> 5) & 3, "byte[2] bits 6-7: destination bits 5-6")
        e.note(
            0,
            "byte[0] bit 3 is the destination's width tag, kept or masked "
            "according to byte[2] bit 1 -- and byte[2] is not decoded at all "
            "for class 2, so which reading applies cannot be recovered",
        )
        e.note(
            2,
            "byte[2] SELECTS THE CLASS-2 FORM -- min/max, select, compare, "
            "step, address-select all live here -- and no property reports "
            "it. `mnemonic` and `minmax_type` both read byte[4] instead",
        )

    if not srcs:
        raise NotEstablished("class-2 operands not established")
    if combine:
        e.put(1, 0, 7, srcs[0][0] & 0x7F, "byte[1]: the combine form's operand, 7 bits")
        e.put(1, 7, 1, int(srcs[0][1]), "byte[1] bit 7: live-after")
    else:
        e.put(1, 1, 6, (srcs[0][0] >> 1) & 0x3F, "byte[1]: operand 0, bits 1-6")
        e.put(1, 7, 1, int(srcs[0][1]), "byte[1] bit 7: live-after")

    tb = 4 if n == 6 else 6  # the type byte `srcs` reads
    mt = r["minmax_type"]
    if mt is not None:
        op, sign, dom = mt
        # minmax_type reads byte[4] whatever the length, while `srcs` takes the
        # operands' low bits from byte[6] on the longer forms. Both are placed
        # where their own rule says, which is what surfaces the disagreement.
        e.put(4, 0, 1, int(op == "min"), "byte[4] bit 0: min or max")
        e.put(4, 1, 1, int(sign == "signed"), "byte[4] bit 1: signedness")
        e.put(4, 2, 1, int(dom == "int"), "byte[4] bit 2: integer or float")
        e.note(4, "byte[4] bits 5-7 are not modelled")
    if not combine:
        e.put(tb, 3, 1, srcs[0][0] & 1, f"byte[{tb}] bit 3: operand 0's low bit")
    if n == 6 and len(srcs) > 1:
        # Only at six bytes does the record fix where operand 1 lives. Longer
        # class-2 forms take their second operand from byte[3], byte[5] or
        # byte[9] according to byte[2], byte[5] bit 7 and byte[7] bit 1 -- none
        # of which any property reports.
        e.put(3, 1, 6, (srcs[1][0] >> 1) & 0x3F, "byte[3]: operand 1, bits 1-6")
        e.put(3, 7, 1, int(srcs[1][1]), "byte[3] bit 7: live-after")
        e.put(tb, 4, 1, srcs[1][0] & 1, f"byte[{tb}] bit 4: operand 1's low bit")
        e.note(3, "byte[3] bit 0 is carried by the type byte, not here")
    elif n == 6:
        e.note(
            3,
            "byte[3] holds an immediate on this form (the half fract family); "
            "no property reports its value",
        )
    else:
        e.note(
            3,
            "past six bytes the POSITION of every operand after the first is "
            "chosen by byte[2], byte[5] bit 7 and byte[7] bit 1, none of which "
            "is decoded -- so no operand after the first can be placed at all",
        )


def _enc_unary(r, e):
    dest, srcs = r["dest"], list(r["srcs"] or ())
    if dest is None:
        raise NotEstablished("class-3 destination not established")
    e.put(0, 0, 3, 0x03, "byte[0] bits 0-2: class 3")
    e.put(0, 4, 4, (dest >> 1) & 0x0F, "byte[0] bits 4-7: destination >> 1")
    e.put(2, 6, 2, (dest >> 5) & 3, "byte[2] bits 6-7: destination bits 5-6")
    e.note(0, "byte[0] bit 3 is the destination's width tag; `dest` masks it away")
    lu = r["last_use"]
    if len(lu) == 2:
        e.put(2, 3, 1, int(lu[0]), "byte[2] bit 3: last use of source 0")
        e.put(2, 4, 1, int(lu[1]), "byte[2] bit 4: last use of source 1")
        if len(srcs) > 1:
            # Pass the value through rather than int() it: put() refuses on an
            # unestablished field, and class-3 opcode 7 is one.
            e.put(2, 5, 1, r["feeds_alu"], "byte[2] bit 5: feeds another")
    e.note(
        2,
        "byte[2] bits 0-2 select the class-3 operation and no property reports "
        "them; `mnemonic` returns 'unary?b2=...' for everything outside "
        "CLASS3_MOV and CLASS3_COPY. Bits 3-5 are the flag bits, claimed above "
        "wherever they are established",
    )
    if srcs:
        e.put(1, 1, 6, (srcs[0][0] >> 1) & 0x3F, "byte[1]: operand 0, bits 1-6")
        e.put(1, 7, 1, int(srcs[0][1]), "byte[1] bit 7: live-after")
        e.note(1, "byte[1] bit 0 is masked away by the 0x7e rule")
    else:
        e.note(1, "on a CLASS3_MOV form byte[1] is part of a literal nothing reports")
    if len(srcs) > 1:
        e.note(
            3,
            "the second operand is byte[3] on a CLASS3_TWO_SRC form and "
            "slot@50 (byte[6..7]) otherwise; byte[2] decides, and byte[2] is "
            "not decoded, so the position cannot be recovered",
        )


def _enc_math(r, e):
    n, mn = r["length"], r["mnemonic"]
    e.put(0, 0, 3, 0x07, "byte[0] bits 0-2: class 7")

    if mn is not None and mn.startswith("barrier"):
        key = _BARRIER_REV.get(mn)
        if key is None:
            raise NotEstablished(f"barrier {mn!r} has no encoding")
        e.put(0, 0, 8, 0x07, "the barrier's three-byte form key")
        e.put(1, 0, 8, 0x04, "the barrier's three-byte form key")
        e.put(2, 0, 8, 0x54, "the barrier's three-byte form key")
        e.put(3, 0, 8, key[0], "barrier flag, byte[3]")
        e.put(4, 0, 8, key[1], "barrier flag, byte[4]")
        if mn == "barrier.threadgroup":
            # insn_len writes this body out in full: "`07 04 54 61 09 00`, six
            # bytes, byte for byte identical in every occurrence". The other
            # four flags are recorded only as their byte[3..4] pair, so their
            # byte[5] is left unclaimed rather than assumed to match.
            e.put(5, 0, 8, 0, "the barrier body is recorded byte for byte")
        else:
            e.note(5, "byte[5] is recorded in full only for barrier.threadgroup")
        return

    srcs = list(r["srcs"] or ())
    if n >= 8:
        if r["dest"] is None:
            raise NotEstablished("class-7 destination not established")
        e.put(3, 0, 8, r["dest"], "byte[3]: the class-7 destination, raw")
    else:
        e.note(3, "a class-7 form shorter than 8 bytes reports no destination")

    scope_bit = None
    if mn is not None and ("_shuffle" in mn or mn.startswith(("simd_", "quad_"))):
        scope_bit = 1 if mn.startswith("simd") else 0

    if mn is not None and "_shuffle" in mn:
        base, _, tag = mn.partition(".")
        _, _, mode = base.partition("_")
        hi = mode in ("shuffle_xor", "shuffle_down")
        lo = mode in ("shuffle_up", "shuffle_down")
        e.put(0, 3, 3, 0, "SIMD_SHUFFLE_FAM: byte[0] bits 3-5")
        e.put(0, 6, 1, 1, "SIMD_SHUFFLE_FAM: byte[0] bit 6")
        e.put(0, 7, 1, int(hi), "byte[0] bit 7: half the shuffle mode")
        e.put(1, 0, 1, int(lo), "byte[1] bit 0: the other half of the mode")
        e.put(1, 2, 1, scope_bit, "byte[1] bit 2: quad or simd scope")
        lane = r["lane"]
        if lane is None:
            raise NotEstablished("cross-lane operand not established")
        e.put(1, 4, 1, int(lane[0] == "reg"), "byte[1] bit 4: lane is a register")
        e.put(6, 1, 7, lane[1], "byte[6]: the lane operand, doubled")
        e.note(6, "byte[6] bit 0 is discarded by the >> 1 scaling")
        e.note(1, "byte[1] bits 1, 3 and 5-7 are not modelled")
    elif mn is not None and scope_bit is not None and n >= 7:
        # A cross-lane reduction. byte[0] carries the family and the high bit
        # of the operation; byte[1]'s low three bits carry the rest.
        _, _, op = mn.partition("_")
        table = {
            "and": (0x0, False),
            "or": (0x0, True),
            "xor": (0x1, False),
            "add": (0x1, True),
            "min.s": (0x2, False),
            "max.s": (0x2, True),
            "min.u": (0x3, False),
            "max.u": (0x3, True),
            "fadd.f16": (0x4, False),
            "fmul.f16": (0x4, True),
            "fmin": (0x5, True),
            "fadd": (0x6, False),
            "fmul": (0x6, True),
            "fmax": (0x7, True),
        }
        if op not in table:
            raise NotEstablished(f"cross-lane operation {mn!r} has no encoding")
        low, hi = table[op]
        e.put(0, 3, 1, scope_bit, "byte[0] bit 3: quad or simd scope")
        e.put(0, 4, 2, 0x3, "SIMD_REDUCE_FAM: byte[0] bits 4-5")
        e.put(0, 6, 1, 0, "SIMD_REDUCE_FAM: byte[0] bit 6")
        e.put(0, 7, 1, int(hi), "byte[0] bit 7: half the operation selector")
        e.put(1, 0, 3, low, "byte[1] bits 0-2: the rest of the operation")
        e.note(1, "byte[1] bits 3-7 are not modelled")
        e.note(6, "byte[6] is 'a constant operand-type selector, not a source'")
    elif mn == "mulhi":
        # The widening multiply. byte[8] is the selector; byte[6] is an
        # operand on this form, which is why it is not placed here.
        e.put(0, 3, 5, D.MULHI_FAM >> 3, "byte[0] bits 3-7: the multiply family")
        e.put(1, 0, 8, 0x00, "byte[1]: the multiply sub-family")
        e.put(8, 2, 6, D.MULHI_SEL >> 2, "byte[8] bits 2-7: widening, not low")
        e.note(8, "byte[8] bits 0-1 are slot@59's, not the selector")
        e.note(10, "byte[10] is not a signedness bit alone; see MULHI_SEL")
    elif not _unknown_mnemonic(mn) and n >= 9:
        # The name may carry a width suffix; the operation is the rest of it.
        # Splitting here rather than keeping two tables is what lets the half
        # forms reuse the float encoding: they differ in the byte[6..7] marker
        # and in nothing else.
        base, _, sfx = mn.partition(".")
        fam = {
            "rint": (False, 0x00, 0x00),
            "floor": (False, 0x00, 0x02),
            "ceil": (False, 0x00, 0x04),
            "trunc": (False, 0x00, 0x06),
            "rsqrt": (True, 0x01, None),
            "exp2": (True, 0x02, None),
            "log2": (False, 0x02, None),
        }.get(base)
        if fam is None:
            raise NotEstablished(f"class-7 operation {mn!r} has no encoding")
        width = r["math_unary_width"]
        marker = {"f32": (0xB0, 0x40), "f16": (0xAC, 0x60)}.get(width)
        if marker is None:
            raise NotEstablished(
                f"class-7 form {mn!r}: operand width {width!r} has no byte[6..7] marker"
            )
        if sfx and sfx != width:
            raise NotEstablished(
                f"class-7 form {mn!r} disagrees with its width {width!r}"
            )
        hi, b1, sel = fam
        e.put(0, 7, 1, int(hi), "byte[0] bit 7: half the operation family")
        e.put(1, 0, 8, b1, "byte[1]: the rest of the operation family")
        e.put(6, 0, 8, marker[0], "byte[6..7]: the operand-width marker")
        e.put(7, 0, 8, marker[1], "byte[6..7]: the operand-width marker")
        if sel is not None:
            e.put(8, 0, 8, sel, "byte[8]: the rounding mode")
        e.note(0, "byte[0] bits 3-6 are not modelled on this form")
    else:
        e.note(
            0,
            "byte[0] bits 3-7 select the class-7 family; only the cross-lane "
            "and named-operation families are established",
        )
        e.note(1, "byte[1] is the operation family and is not established here")

    # A slot the decoder reports as a LITERAL is placed from `math_imms`
    # rather than from `srcs`, and it also has to be skipped when the reported
    # sources are handed out to the remaining slots -- otherwise the second
    # operand would be encoded into the first one's field. With no literals
    # this is byte for byte the assignment that was here before.
    imms = dict(r["math_imms"] or ())
    if 41 in imms:
        e.put(5, 1, 7, imms[41] & 0x7F, "byte[5]: slot@41, a literal operand")
        e.put(6, 0, 1, imms[41] >> 7, "slot@41 bit 7: byte[6] bit 0")
        e.note(5, "byte[5] bit 0 is discarded by the >> 1 scaling")
    elif srcs:
        e.put(5, 1, 7, srcs.pop(0)[0], "byte[5]: slot@41, the first class-7 operand")
        e.note(5, "byte[5] bit 0 is discarded by the >> 1 scaling")
    else:
        e.note(5, "no operand reported in slot@41")
    if mn is None or "_shuffle" not in mn:
        # slot@50 is reported only when byte[6] is a source rather than a
        # selector, and slot@59 only at twelve bytes -- so the COUNT of
        # reported operands, together with the length, says which slots are
        # filled without needing byte[6] itself.
        rest = list(srcs)
        v59 = None
        if 59 in imms:
            v59 = imms[59]
        elif n >= 12 and rest:
            v59 = rest.pop()[0]
        if v59 is not None:
            e.put(7, 3, 5, v59 & 0x1F, "slot@59: byte[7] bits 3-7")
            e.put(8, 0, 2, v59 >> 5, "slot@59: byte[8] bits 0-1")
            e.note(7, "byte[7] bits 1-2 sit between slot@50 and slot@59")
            e.note(8, "byte[8] bits 2-7 sit above slot@59")
        v50 = imms[50] if 50 in imms else (rest.pop(0)[0] if rest else None)
        if v50 is not None:
            e.put(6, 2, 6, v50 & 0x3F, "slot@50: byte[6] bits 2-7")
            e.put(7, 0, 1, v50 >> 6, "slot@50: byte[7] bit 0")
            e.note(6, "byte[6] bits 0-1 sit below slot@50")
        else:
            e.note(6, "byte[6] is a selector here, and its values are not decoded")
    e.note(2, "byte[2] of class 7 is read only as a length key; no property reports it")
    e.note(4, "byte[4] of class 7 is not modelled")


_LAYOUTS = {
    "end": _enc_end,
    "preamble": _enc_preamble,
    "load": _enc_mem,
    "store": _enc_mem,
    "atomic": _enc_mem,
    "mov": _enc_mov,
    "ctrl": _enc_ctrl,
    "alu": _enc_alu,
    "minmax": _enc_minmax,
    "unary": _enc_unary,
    "math": _enc_math,
}

# Kinds decode() can emit for which NO layout is established. Refused by name
# rather than silently missing, so that a new kind cannot quietly fall through
# into "encodes as zeros".
#
# Note for the record: `Insn.srcs` returns `()` for every one of these, because
# it ends in `if self.kind != "alu": return ()`. Under this project's own
# convention `()` means "established: there are none", and for class 6 that
# directly contradicts class6_len's own comment -- "No destination, no sources:
# neither is established". That is a decoder finding, not something to encode
# around.
_NO_LAYOUT = {
    "tex": "class 5: byte[6] names an operation but no operand layout is derived",
    "class6": "class 6: 'No destination, no sources: neither is established'",
    "imgwrite": "the image write is matched whole; nothing inside it is derived",
    "cvt": "class 7 convert: 'Class 0x7 (convert) is not established'",
}


def encode_partial(insn):
    """Place every bit an established rule covers; leave the rest zero.

    Refuses on a form the decoder itself calls unestablished -- `srcs is None`
    -- and on a kind with no layout at all.
    """
    r = insn if isinstance(insn, dict) else record(insn)
    kind = r["kind"]
    if kind in _NO_LAYOUT:
        raise NotEstablished(f"{kind}: {_NO_LAYOUT[kind]}")
    fn = _LAYOUTS.get(kind)
    if fn is None:
        raise NotEstablished(f"{kind}: no layout is established for this kind")
    if r["srcs"] is None:
        raise NotEstablished(
            f"{kind}: the decoder reports srcs=None, which is this project's "
            "own signal that the operand layout is not established"
        )
    e = Encoding(r["length"])
    fn(r, e)
    return e


def encode(insn):
    """Bytes for an instruction whose layout is established, or refuse.

    Strict: every bit must be placed by a rule. `NotEstablished` names the
    bytes that are not, which is the whole point -- the refusal is the finding.
    """
    e = encode_partial(insn)
    if not e.complete():
        gaps = ", ".join(
            f"byte[{i}]" + (f" ({e.notes[i]})" if i in e.notes else "")
            for i in e.unmodelled()
        )
        raise NotEstablished(f"{insn if isinstance(insn, dict) else insn!r}: {gaps}")
    if e.conflicts:
        raise NotEstablished(f"contradictory field rules: {e.conflicts}")
    return bytes(e.data)
