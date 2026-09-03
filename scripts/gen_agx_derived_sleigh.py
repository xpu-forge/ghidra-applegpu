#!/usr/bin/env python3
"""Apple GPU M4-class (G16) SLEIGH constructor generator.

Drives `tools/derive/agx_decode.py` -- the decoder derived by minimal-pair
differential compilation -- and emits the
constructors a Ghidra processor variant needs to frame real M4 shader code the
way that decoder frames it.

WHY GENERATED.  The hand-written G13 grammar and the Mesa-transcribed AGX2
grammar are models of a different encoding; swept over the thirteen genuine
M4-class binaries they leave 61% and 75% of bytes undecoded, and of what they
do emit only a fifth starts on an instruction boundary the derived decoder
recognises.  The derived decoder frames all thirteen end to end.  Its framing
rules live in Python tables that are edited as evidence arrives, so the grammar
has to be regenerated from them rather than transcribed once by hand.

SOURCE OF TRUTH: tools/derive/agx_decode.py.  Every byte value, mask and length
in the output is read out of that module at generation time -- this file
imports it and never restates a constant.  What IS transcribed here is the
module's *dispatch order*: `decode()` and `insn_len()` are an if/elif chain,
and the order in which their tables are consulted is control flow, not data.
The chain is reproduced in `build_rules()` below, one commented block per
branch, in the same order.

HOW VARIABLE LENGTH IS HANDLED.  Same scheme as scripts/gen_agx2_sleigh.py:
one 16-bit token per even byte position (w0 = bytes 0..1, w1 = bytes 2..3, ...
w7 = bytes 14..15), chained with `;`.  A constructor consumes exactly as many
tokens as its form is long, so an 8-byte instruction writes four token groups
and is eight bytes.  Fields are named for the BYTE and bit range they cover
(b4_0_1 is byte 4 bits 0..1) and defined inside whichever token holds them; no
field crosses a token boundary.

    Consequence, and it is a real limit: a constructor cannot test a byte that
    lies beyond its own length, because the pattern's span IS the instruction
    length.  Where the derived decoder does that, it is recorded in the
    "NOT EXPRESSIBLE" list printed by --report and noted in the output header.

HOW PRIORITY IS HANDLED.  The decoder is first-match-wins over an ordered rule
list.  SLEIGH has no such rule: it resolves an overlap only when one pattern's
fixed bits are a superset of the other's, and reports anything else as
"constructor patterns cannot be distinguished" -- a hard error under
`sleigh -l -e`.  So every rule is emitted as its set difference against all
higher-priority rules:

    piece(R_k) = R_k \\ (R_0 u ... u R_k-1)

computed as a union of rectangles, each rectangle being the rule's own
constraints plus some pinned bits plus one `field != value` term.  The result
is a set of constructors that are pairwise DISJOINT, so the compiler has
nothing to arbitrate and the decode is the derived decoder's decode by
construction.

MNEMONICS AND OPERANDS are only as good as the derivation: a form whose
operand layout `agx_decode.py` declines to report gets no operand here either.

Usage:  gen_agx_derived_sleigh.py [--out FILE] [--report]
Requires AGX_DERIVE_DIR (default ~/Development/ghidra-applegpu/tools/derive).
"""

import os
import sys
from collections import defaultdict

DERIVE_DIR = os.environ.get(
    "AGX_DERIVE_DIR",
    os.path.expanduser("~/Development/ghidra-applegpu/tools/derive"),
)
if DERIVE_DIR not in sys.path:
    sys.path.insert(0, DERIVE_DIR)

import agx_decode as D  # noqa: E402

MAX_BYTES = 16
MAX_WORDS = MAX_BYTES // 2

NOTES = []  # things the generator could not express, reported verbatim


# ---------------------------------------------------------------------------
# Atoms, rules, pieces
# ---------------------------------------------------------------------------
def runs(mask):
    """Contiguous 1-runs of an 8-bit mask, as (lo, hi) inclusive."""
    out = []
    i = 0
    while i < 8:
        if (mask >> i) & 1:
            j = i
            while j < 8 and (mask >> j) & 1:
                j += 1
            out.append((i, j - 1))
            i = j
        else:
            i += 1
    return out


def atoms(byte, mask, value):
    """(byte, lo, hi, val) atoms for `(text[byte] & mask) == value`."""
    out = []
    for lo, hi in runs(mask):
        w = (1 << (hi - lo + 1)) - 1
        out.append((byte, lo, hi, (value >> lo) & w))
    return out


def fbits(byte, lo, hi):
    """Global bit mask of a field, over the whole instruction."""
    return ((1 << (hi - lo + 1)) - 1) << (byte * 8 + lo)


class Rule:
    """One branch of the derived decoder's if/elif chain, as fixed bits."""

    __slots__ = ("pri", "n", "mn", "ops", "src", "mask", "val")

    def __init__(self, pri, n, mn, pos, ops, src):
        self.pri, self.n, self.mn, self.ops, self.src = pri, n, mn, ops, src
        self.mask = 0
        self.val = 0
        for b, lo, hi, v in pos:
            fm = fbits(b, lo, hi)
            self.mask |= fm
            self.val |= (v << (b * 8 + lo)) & fm


class Piece:
    """A rectangle of encodings claimed by one rule: fixed bits, nothing else.

    Everything is expressed as PINNED BITS and never as `field != value`.  That
    is not a stylistic choice.  SLEIGH compiles a `!=` term into an OrPattern
    over every other value the field can take -- 255 alternatives for a byte --
    and concatenating two such terms multiplies them.  A first cut of this
    generator used `!=` for the exclusions below and the compiler ran out of
    heap building the patterns.  A complement is emitted instead as the
    standard disjoint bit decomposition: not(f == v) is the union, over each
    bit of f, of "the bits above it match v and this one does not".
    """

    __slots__ = ("rule", "mask", "val")

    def __init__(self, rule, mask, val):
        self.rule, self.mask, self.val = rule, mask, val

    @property
    def n(self):
        return self.rule.n


def bit_bytes(mask):
    return {i // 8 for i in range(MAX_BYTES * 8) if (mask >> i) & 1}


def diff(p, e):
    """p \\ e, as a list of pieces, all of them pure conjunctions of bits."""
    if (p.val ^ e.val) & p.mask & e.mask:
        return [p]  # disjoint already
    if (e.mask & p.mask) == p.mask:
        # e fixes everything p fixes and more: e is a strict refinement of p,
        # e is the higher-priority rule, and that is the one overlap relation
        # SLEIGH resolves by itself -- in the direction the decoder wants.
        return [p]
    residual = e.mask & ~p.mask
    bits = [i for i in range(MAX_BYTES * 8) if (residual >> i) & 1]
    out = []
    prefix_mask = prefix_val = 0
    for i in bits:
        if i // 8 >= p.n:
            NOTES.append(
                f"cannot express: {p.rule.mn} (len {p.n}, {p.rule.src}) must be "
                f"separated from {e.mn} ({e.src}) by byte {i // 8}, which lies "
                f"beyond its own length"
            )
            continue
        b = (e.val >> i) & 1
        out.append(
            Piece(
                p.rule,
                p.mask | prefix_mask | (1 << i),
                p.val | prefix_val | ((b ^ 1) << i),
            )
        )
        prefix_mask |= 1 << i
        prefix_val |= b << i
    return out


def merge(pieces):
    """Collapse a rule's rectangles back into as few as possible.

    Complementing a byte one bit at a time is exact but verbose: excluding a
    dozen values from a five-bit field yields dozens of one-bit-deeper
    rectangles where twenty would do, and the verbosity multiplies across
    independent exclusions.  Two rectangles of the SAME rule with the same
    fixed-bit mask whose values differ in exactly one bit have a rectangle for
    their union -- drop that bit.  Iterating to a fixpoint is Quine-McCluskey
    on the pieces, and it is exact: no encoding is added or lost, and the
    pieces stay pairwise disjoint.
    """
    cur = list(pieces)
    while True:
        groups = defaultdict(dict)
        for p in cur:
            groups[(id(p.rule), p.mask)][p.val] = p
        out = []
        merged = False
        for (_, mask), d in groups.items():
            bits = [i for i in range(MAX_BYTES * 8) if (mask >> i) & 1]
            done = set()
            for v in sorted(d):
                if v in done:
                    continue
                for i in bits:
                    w = v ^ (1 << i)
                    if w in d and w not in done:
                        done.add(v)
                        done.add(w)
                        out.append(Piece(d[v].rule, mask & ~(1 << i), v & ~(1 << i)))
                        merged = True
                        break
                else:
                    done.add(v)
                    out.append(d[v])
        cur = out
        if not merged:
            return cur


def resolve(rules):
    pieces = []
    for i, r in enumerate(rules):
        cur = [Piece(r, r.mask, r.val)]
        # To a fixpoint, not one pass.  diff() leaves a piece alone when the
        # higher-priority rule is a strict refinement of it, because SLEIGH
        # resolves that case itself -- but a LATER subtraction can pin a bit
        # the refining rule does not, and the refinement relation is then gone.
        # Sweeping until nothing changes is what closes that hole; a single
        # pass left a `br` overlapping a class-7 fallback and the compiler
        # caught it.
        while True:
            changed = False
            for e in rules[:i]:
                nxt = []
                for p in cur:
                    d = diff(p, e)
                    if len(d) != 1 or d[0] is not p:
                        changed = True
                    nxt.extend(d)
                cur = nxt
                if not cur:
                    break
            if not changed or not cur:
                break
        if not cur:
            NOTES.append(
                f"shadowed (unreachable in the derived decoder too): "
                f"{r.mn} len {r.n} -- {r.src}"
            )
        pieces.extend(cur)
    return merge(dedup(pieces))


def dedup(pieces):
    """Drop pieces whose pattern another, higher-priority piece already has.

    Two rules can reduce to the same fixed bits once an out-of-range test has
    been dropped (see the "approximated" notes): FORM_LEN carries byte[2] 0x23
    at byte[4] & 0xa0 of both 0x00 and 0x80, and a four-byte form cannot read
    byte[4].  SLEIGH rejects duplicate patterns outright, and the derived
    decoder would take the earlier one, so that is what is kept.  A duplicate
    whose LENGTHS disagree is a real contradiction and is reported.
    """
    best = {}
    for p in pieces:
        k = (p.mask, p.val)
        cur = best.get(k)
        if cur is None:
            best[k] = p
            continue
        if cur.n != p.n:
            NOTES.append(
                f"contradiction: identical pattern claimed at {cur.n} bytes by "
                f"{cur.rule.src} and at {p.n} by {p.rule.src}; keeping the "
                f"higher-priority {cur.rule.src}"
            )
        if p.rule.pri < cur.rule.pri:
            best[k] = p
    return [p for p in pieces if best.get((p.mask, p.val)) is p]


# ---------------------------------------------------------------------------
# The rule list: a transcription of decode() / insn_len() dispatch order.
# ---------------------------------------------------------------------------
# Operand policy.  Fields are displayed RAW, exactly as agx_decode.py reads
# them off the bytes, and only where that module reports a field at all:
#
#   f_dst   byte[0] bits 3..7 -- the destination FIELD.  The register it names
#           needs the width: at f32 it is field & ~1, at f16 the field itself,
#           and for class 4 it is (field & ~1) | (byte[2] bit 2), which spans
#           two bytes and therefore cannot be one SLEIGH field.  The raw field
#           is shown rather than a half-decoded register.
#   f_b1    byte[1] -- source 0 on float arithmetic, the literal on the
#           two-byte mov, the special-register selector on a get_sr.
#   f_b3    byte[3] -- source 1 on float arithmetic; the destination on class 7
#           forms of eight bytes or more; the register field of a load, store
#           or atomic; the predicate of an `if`; the pop count of an `endif`.
#   f_b4    byte[4] -- the load/store argument-table slot.
#
# Deliberately absent: no destination on class 7 forms shorter than 8 bytes, on
# the texture class, on the four-byte class-2 form, or on `else` and the loop
# latch -- agx_decode.py reports None for each, and a plausible register that
# happens to be live is exactly the claim this work has been wrong about.
OPS_NONE = ()
OPS_DST = ("f_dst",)
OPS_ALU = ("f_dst", "f_b1", "f_b3")
OPS_MEM = ("f_b3", "f_b4")
OPS_MATH = ("f_b3",)  # class 7 puts its destination in byte[3], not byte[0]
OPS_SRC2 = ("f_b1", "f_b3")


def build_rules():
    R = []
    ctr = [0]

    def add(n, mn, cons, ops=OPS_NONE, src=""):
        pos = []
        for byte, mask, value in cons:
            pos.extend(atoms(byte, mask, value))
        keep = [a for a in pos if a[0] < n]
        if len(keep) != len(pos):
            dropped = sorted({a[0] for a in pos if a[0] >= n})
            NOTES.append(
                f"approximated: {mn} len {n} ({src}) is selected by byte(s) "
                f"{dropped} in the derived decoder, beyond its own length; the "
                f"constructor drops that test and claims the form on the "
                f"remaining bytes"
            )
        R.append(Rule(ctr[0], n, mn, keep, ops, src))
        ctr[0] += 1

    # -- decode(): b in (LOAD, STORE) --------------------------------------
    # mem_len(): 12 when byte[1] & 3 == 3, else 14.  mem_kind(): a load with
    # byte[1] & MEM_ATOMIC set is a read-modify-write.
    for b0 in (D.LOAD, D.STORE):
        for lo2 in range(4):
            n = 12 if (lo2 & 0x03) == 0x03 else 14
            kind = D.mem_kind(b0, lo2)
            tg = "tg." if (lo2 & D.MEM_THREADGROUP) else ""
            if kind == "atomic":
                mn = f"atomic.{tg}op"
                ops = ("f_atm_tg", "f_b3") if n == 12 else ("f_atm_dev", "f_b3")
            else:
                mn = f"{tg}{kind}"
                ops = OPS_MEM
            add(n, mn, [(0, 0xFF, b0), (1, 0x03, lo2)], ops, "mem_len/mem_kind")

    # -- decode(): b == IMAGE_WRITE ----------------------------------------
    add(16, "imgwrite", [(0, 0xFF, D.IMAGE_WRITE)], OPS_NONE, "IMAGE_WRITE")

    # -- decode(): b == END ------------------------------------------------
    add(4, "end", [(0, 0xFF, D.END)], OPS_NONE, "END")

    # -- decode(): imm_form() -- class 4, the mov class ---------------------
    # imm_form consults CLASS4_LEN on byte[2] & ~0x20 FIRST and only then falls
    # back to "byte[1] bit 7 clear means the two-byte short immediate".  The
    # two-byte form cannot test byte[2] -- byte[2] is the NEXT instruction's
    # byte[0] -- so instead of subtracting the table forms from it, the table
    # forms are split on byte[1] bit 7 here.  That makes each of them a strict
    # refinement of the two-byte pattern where the two overlap, which is the
    # one relation SLEIGH resolves in the direction the decoder wants.
    for b2, n in sorted(D.CLASS4_LEN.items()):
        if b2 in (0x10, 0x11, 0x14):
            mn, ops = "get_sr", ("f_dst", "f_sr")
        elif b2 == 0x02:
            mn, ops = "mov.imm32", OPS_DST
        else:
            mn, ops = f"mov.m{b2:02x}", OPS_DST
        for b1hi in (0x00, 0x80):
            add(
                n,
                mn,
                [(0, 0x07, 0x04), (2, 0xDF, b2), (1, 0x80, b1hi)],
                ops,
                f"CLASS4_LEN[{b2:#04x}]",
            )
    add(
        2,
        "mov.imm7",
        [(0, 0x07, 0x04), (1, 0x80, 0x00)],
        ("f_dst", "f_b1"),
        "imm_form 2-byte",
    )

    # -- decode(): class6_len() --------------------------------------------
    # 6 + 2*(byte[4] bit 0) + 4*(byte[4] bit 1).
    for b4 in range(4):
        n = 6 + 2 * (b4 & 1) + 4 * ((b4 >> 1) & 1)
        add(n, "class6", [(0, 0x07, 0x06), (4, 0x03, b4)], OPS_NONE, "class6_len")

    # -- decode(): ctrl_form() ---------------------------------------------
    for b0 in D.CTRL_B0:
        for (b1, b2), (n, name) in D.CTRL_FORMS.items():
            # byte[3] is an operand only on `if` (a predicate name) and
            # `endif` (a pop count).  On `else` it is the constant 0x19, on the
            # loop latch it is not established, and on `br` bytes 3..8 are the
            # displacement -- rendered below, not as a byte.
            ops = ("f_b3",) if name in ("if", "endif") else OPS_NONE
            add(
                n,
                name,
                [(0, 0xFF, b0), (1, 0xFF, b1), (2, 0xFF, b2)],
                ops,
                f"CTRL_FORMS[{b1:#04x},{b2:#04x}]",
            )

    # -- insn_len(): kind == "tex" -----------------------------------------
    # The texture class reports no destination field: `dest` is None for it.
    add(14, "tex", [(0, 0x07, 0x05)], ("f_tex",), "classify tex = 14")

    # -- insn_len(): kind == "minmax" (class 2) ----------------------------
    C2 = 0x02
    for b2 in sorted(D.CLASS2_FOUR_BYTE):
        # Established to have NO register destination: byte[0] and byte[2] are
        # the opcode, byte[1] and byte[3] the two operands.
        add(
            4,
            "minmax.cmp",
            [(0, 0x07, C2), (2, 0xFF, b2)],
            OPS_SRC2,
            "CLASS2_FOUR_BYTE",
        )
    for (c, b2, b4), n in D.FORM_LEN_B4.items():
        if c == C2:
            add(
                n,
                "minmax",
                [(0, 0x07, C2), (2, 0xFF, b2), (4, 0xFF, b4)],
                OPS_DST,
                f"FORM_LEN_B4[{c:#04x},{b2:#04x},{b4:#04x}]",
            )
    for (c, b2, b4a), n in D.FORM_LEN.items():
        if c == C2:
            add(
                n,
                "minmax",
                [(0, 0x07, C2), (2, 0xFF, b2), (4, 0xA0, b4a)],
                OPS_DST,
                f"FORM_LEN[{c:#04x},{b2:#04x},{b4a:#04x}]",
            )
    for v in (2, 4, 6):
        add(
            6,
            "minmax",
            [(0, 0x07, C2), (2, 0x07, v)],
            OPS_DST,
            "class 2 even-low-three-bits family = 6",
        )
    add(
        10,
        "minmax",
        [(0, 0x07, C2), (4, 0x02, 0x02)],
        OPS_DST,
        "class 2 fallback byte[4] bit 1",
    )
    for b0bit in (0, 1):
        add(
            6 + 2 * b0bit,
            "minmax",
            [(0, 0x07, C2), (4, 0x03, b0bit)],
            OPS_DST,
            "class 2 fallback 6 + 2*byte[4] bit 0",
        )

    # -- insn_len(): kind == "unary" (class 3) -----------------------------
    C3 = 0x03
    for b2 in sorted(D.CLASS3_MOV):
        add(4, "unary.mov", [(0, 0x07, C3), (2, 0xFF, b2)], OPS_DST, "CLASS3_MOV")
    for b2 in sorted(D.CLASS3_COPY):
        add(
            4,
            "unary.copy",
            [(0, 0x07, C3), (2, 0xFF, b2)],
            ("f_dst", "f_b1"),
            "CLASS3_COPY",
        )
    for b2 in sorted(D.CLASS3_FOUR_BYTE_EXACT):
        add(
            4,
            "unary",
            [(0, 0x07, C3), (2, 0xFF, b2)],
            ("f_dst", "f_b1"),
            "CLASS3_FOUR_BYTE_EXACT",
        )
    m = ~D.CLASS3_FLAG_BITS & 0xFF
    for v in sorted({x & m for x in D.CLASS3_FOUR_BYTE}):
        add(
            4,
            "unary",
            [(0, 0x07, C3), (2, m, v)],
            OPS_DST,
            "CLASS3_FOUR_BYTE via _b2set",
        )
    for (c, b2, b4), n in D.FORM_LEN_B4.items():
        if c == C3:
            add(
                n,
                "unary",
                [(0, 0x07, C3), (2, 0xFF, b2), (4, 0xFF, b4)],
                OPS_DST,
                f"FORM_LEN_B4[{c:#04x},{b2:#04x},{b4:#04x}]",
            )
    for (c, b2, b4a), n in D.FORM_LEN.items():
        if c == C3:
            add(
                n,
                "unary",
                [(0, 0x07, C3), (2, 0xFF, b2), (4, 0xA0, b4a)],
                OPS_DST,
                f"FORM_LEN[{c:#04x},{b2:#04x},{b4a:#04x}]",
            )
    # The flip search: for an unmatched byte[2] the decoder retries the table
    # at byte[2] ^ 0x08, then ^ 0x20, then ^ 0x28.  Emitted in that order so
    # the earlier flip wins where two flips reach different entries.
    for flip in (0x08, 0x20, 0x28):
        for (c, b2, b4a), n in D.FORM_LEN.items():
            if c == C3:
                add(
                    n,
                    "unary",
                    [(0, 0x07, C3), (2, 0xFF, b2 ^ flip), (4, 0xA0, b4a)],
                    OPS_DST,
                    f"FORM_LEN[{c:#04x},{b2:#04x},{b4a:#04x}] via flip {flip:#04x}",
                )
    for b4 in range(4):
        add(
            6 + 2 * (b4 & 1) + 4 * ((b4 >> 1) & 1),
            "unary",
            [(0, 0x07, C3), (4, 0x03, b4)],
            OPS_DST,
            "class 3 fallback 6 + 2*bit0 + 4*bit1",
        )

    # -- insn_len(): kind == "alu" (classes 0 and 1) -----------------------
    for c in (D.CLASS_ARITH_HALF, 0x01):
        w = D.ARITH_WIDTH3[c]
        if c == 0x00:
            add(
                4,
                "alu.zero",
                [(0, 0xFF, 0x00), (1, 0xFF, 0x00)],
                OPS_NONE,
                "byte[0]==0 and byte[1]==0",
            )
        add(
            4,
            f"alu.{w}",
            [(0, 0x07, c), (2, 0x9C, 0x18)],
            OPS_DST,
            "(byte[2] & 0x9c) == 0x18",
        )
        for b2, n in D.ARITH_FORM_LEN.items():
            add(
                n,
                f"alu.{w}",
                [(0, 0x07, c), (2, 0xFF, b2)],
                OPS_DST,
                f"ARITH_FORM_LEN[{b2:#04x}]",
            )
        for b2 in D.IMMEDIATE_FORMS:
            add(
                6,
                f"{D.OPCODE[b2 & 7]}.{w}.imm",
                [(0, 0x07, c), (2, 0xFF, b2)],
                ("f_dst", "f_b1", "f_b3"),
                f"IMMEDIATE_FORMS {b2:#04x}",
            )
        for opc in (4, 5, 6):
            for b4 in range(4):
                n = 6 + 2 * (b4 & 1)
                if b4 & 0x02:
                    n += 4
                    if opc == 5 and w != "f16":
                        n += 2
                add(
                    n,
                    f"{D.OPCODE[opc]}.{w}",
                    [(0, 0x07, c), (2, 0x07, opc), (4, 0x03, b4)],
                    OPS_ALU,
                    "byte[4] extension rule",
                )

    # -- insn_len(): kind == "math" (class 7) ------------------------------
    C7 = 0x07
    add(
        6,
        "barrier",
        [(0, 0xFF, 0x07), (1, 0xFF, 0x04), (2, 0xFF, 0x54)],
        OPS_NONE,
        "threadgroup barrier 07 04 54",
    )
    for (b2, b7), n in D.SIMD_LEN.items():
        add(
            n,
            "simd",
            [(0, 0x07, C7), (2, 0xFF, b2), (7, 0xFF, b7)],
            OPS_MATH,
            f"SIMD_LEN[{b2:#04x},{b7:#04x}]",
        )
    for (fam, b1lo), n in D.MATH_LEN_FAM.items():
        # The class gate matters: MATH_LEN_FAM is consulted only once
        # classify() has reported "math", i.e. byte[0] & 7 == 7.  Keying on
        # byte[0] & 0xf8 alone would claim byte[0] = 0x18 -- an f16 arithmetic
        # form -- as a 12-byte math instruction.
        add(
            n,
            "math",
            [(0, 0x07, C7), (0, 0xF8, fam), (1, 0x0F, b1lo)],
            OPS_MATH,
            f"MATH_LEN_FAM[{fam:#04x},{b1lo:#x}]",
        )
    for (b1, b2, b4, b6), n in D.MATH_LEN_B2.items():
        add(
            n,
            "math",
            [(0, 0x07, C7), (1, 0xFF, b1), (2, 0xFF, b2), (4, 0xFF, b4), (6, 0xFF, b6)],
            OPS_MATH,
            "MATH_LEN_B2",
        )
    for (b1, b4, b6), n in D.MATH_LEN_B4.items():
        add(
            n,
            "math",
            [(0, 0x07, C7), (1, 0xFF, b1), (4, 0xFF, b4), (6, 0xFF, b6)],
            OPS_MATH,
            "MATH_LEN_B4",
        )
    for (b1, b6), n in D.MATH_LEN.items():
        add(
            n,
            "math",
            [(0, 0x07, C7), (1, 0xFF, b1), (6, 0xFF, b6)],
            OPS_MATH,
            f"MATH_LEN[{b1:#04x},{b6:#04x}]",
        )
    for b1 in (0x00, 0x01, 0x02, 0x11, 0x21):
        add(
            10,
            "math",
            [(0, 0x07, C7), (1, 0xFF, b1)],
            OPS_MATH,
            "math byte[1] fallback = 10",
        )
    add(
        8,
        "math",
        [(0, 0x07, C7), (1, 0xFF, 0x07)],
        OPS_MATH,
        "math byte[1] == 0x07 fallback = 8",
    )

    return R


# ---------------------------------------------------------------------------
# SLEIGH emission
# ---------------------------------------------------------------------------
def fname(b, lo, hi):
    return f"b{b}_{lo}_{hi}"


OPERAND_FIELDS = {
    # name        byte  lo  hi   attach-name table
    "f_dst": (0, 3, 7, None),
    "f_b1": (1, 0, 7, None),
    "f_b3": (3, 0, 7, None),
    "f_b4": (4, 0, 7, None),
    "f_sr": (1, 0, 7, "sr"),
    "f_tex": (6, 0, 7, "tex"),
}
# The two atomic-operation fields are not byte-aligned: the device form holds a
# 4-bit code at bit 1 of the little-endian word at byte[12..13], the 12-byte
# threadgroup form at bit 6 of the word at byte[10..11].  Both lie inside one
# 16-bit token, so both are ordinary fields.
WORD_OPERAND_FIELDS = {
    "f_atm_dev": (6, 1, 4, "atm"),
    "f_atm_tg": (5, 6, 9, "atm"),
}


def name_table(kind):
    if kind == "sr":
        return [D.SR_NAMES.get(i, f"sel_{i:02x}") for i in range(256)]
    if kind == "tex":
        return [D.TEX_OPS.get(i, f"texop_{i:02x}") for i in range(256)]
    if kind == "atm":
        return [D.ATOMIC_OP.get(i, f"aop_{i:x}") for i in range(16)]
    raise KeyError(kind)


def mask_fields(mask, val):
    """Maximal contiguous runs of `mask`, per byte, as (byte, lo, hi, value)."""
    out = []
    for b in range(MAX_BYTES):
        m = (mask >> (b * 8)) & 0xFF
        if not m:
            continue
        v = (val >> (b * 8)) & 0xFF
        for lo, hi in runs(m):
            out.append((b, lo, hi, (v >> lo) & ((1 << (hi - lo + 1)) - 1)))
    return out


def emit(pieces):
    used = set()
    for p in pieces:
        for b, lo, hi, _ in mask_fields(p.mask, p.val):
            used.add((b, lo, hi))
    for nm, (b, lo, hi, _) in OPERAND_FIELDS.items():
        used.add((b, lo, hi))

    lines = []
    byword = defaultdict(list)
    for b, lo, hi in sorted(used):
        byword[b // 2].append((b, lo, hi))
    opname = defaultdict(list)
    for nm, (b, lo, hi, _) in OPERAND_FIELDS.items():
        opname[(b, lo, hi)].append(nm)
    for w in range(MAX_WORDS):
        lines.append(f"# bytes {2 * w}..{2 * w + 1}")
        lines.append(f"define token w{w} (16)")
        lines.append(f"    wf{w} = (0,15)")
        for b, lo, hi in byword.get(w, []):
            off = (b % 2) * 8
            lines.append(f"    {fname(b, lo, hi)} = ({off + lo},{off + hi})")
            for nm in opname.get((b, lo, hi), ()):
                lines.append(f"    {nm} = ({off + lo},{off + hi})")
        for nm, (ww, lo, hi, _) in WORD_OPERAND_FIELDS.items():
            if ww == w:
                lines.append(f"    {nm} = ({lo},{hi})")
        lines.append(";")
        lines.append("")

    # The branch displacement is a 48-bit signed field at byte[3], counting
    # bytes from the branch's own first byte -- measured by growing a guarded
    # body one store at a time, and landing on the matching endif every time
    # over a 24-bit magnitude range.  A SLEIGH field cannot cross a token, and
    # bytes 3..8 are not aligned to the 16-bit token grid, so the ten-byte
    # branch is retokenised: two bytes, then one, then six, then one.  Byte 9
    # is 0x00 in all 44 occurrences and is consumed unconstrained.
    lines.append("define token brt2 (8)")
    lines.append("    br_b2 = (0,7)")
    lines.append(";")
    lines.append("define token brt48 (48)")
    lines.append("    br_disp = (0,47) signed")
    lines.append(";")
    lines.append("define token brt9 (8)")
    lines.append("    br_b9 = (0,7)")
    lines.append(";")
    lines.append("")
    lines.append(
        "brdest: reloc is br_disp "
        "[ reloc = inst_start + br_disp; ] { export *:4 reloc; }"
    )
    lines.append("")

    for nm, spec in list(OPERAND_FIELDS.items()) + list(WORD_OPERAND_FIELDS.items()):
        kind = spec[3]
        if kind is None:
            continue
        tbl = name_table(kind)
        lines.append(f"attach names {nm} [")
        for i in range(0, len(tbl), 8):
            lines.append("    " + " ".join(f'"{x}"' for x in tbl[i : i + 8]))
        lines.append("];")
        lines.append("")

    ctors = []
    for p in pieces:
        if p.rule.mn == "br" and bit_bytes(p.mask) <= {0, 1, 2} and p.n == 10:
            f = mask_fields(p.mask, p.val)
            w0 = " & ".join(
                f"{fname(b, lo, hi)}=0x{v:x}" for b, lo, hi, v in f if b < 2
            )
            b2v = [v for b, lo, hi, v in f if b == 2]
            ctors.append(
                f":br brdest is {w0} ; br_b2=0x{b2v[0]:x} ; brdest ; br_b9 "
                f"{{ goto brdest; }}"
            )
            continue
        nwords = (p.n + 1) // 2
        terms = defaultdict(list)
        for b, lo, hi, v in mask_fields(p.mask, p.val):
            terms[b // 2].append(f"{fname(b, lo, hi)}=0x{v:x}")
        ops = []
        for o in p.rule.ops:
            if o in OPERAND_FIELDS:
                w = OPERAND_FIELDS[o][0] // 2
                if OPERAND_FIELDS[o][0] >= p.n:
                    continue
            else:
                w = WORD_OPERAND_FIELDS[o][0]
                if w * 2 + 1 >= p.n:
                    continue
            ops.append(o)
            terms[w].append(o)
        parts = []
        for w in range(nwords):
            parts.append(" & ".join(terms[w]) if terms.get(w) else f"wf{w}")
        pat = " ; ".join(parts)
        disp = p.rule.mn + (" " + ", ".join(ops) if ops else "")
        ctors.append(f":{disp} is {pat} {{ agx_op(); }}")
    return "\n".join(lines), ctors


HEADER = """# ============================================================================
# Apple GPU M4-class (G16) instruction constructors.
#
# GENERATED -- DO NOT EDIT BY HAND.  Regenerate with:
#     scripts/gen_agx_derived_sleigh.py --out applegpu_derived.sinc
#
# SOURCE OF TRUTH: tools/derive/agx_decode.py, the decoder derived on an M4 Max
# by minimal-pair differential compilation and load correlation.  Every byte
# value, mask and length below is read out of that module at generation time.
# Edit the tables there, not this file.
#
# WHAT THE SOURCE HAS BEHIND IT (evidence that transfers to this grammar, and
# does not depend on the grammar agreeing with the decoder that produced it):
#   * it frames all thirteen genuine M4-class binaries end to end, 4110/4110
#     bytes, with no leftover;
#   * 17 of 17 branch displacements written by Apple's own compiler land
#     exactly on the instruction boundaries it computes;
#   * lengths are measured on shaders whose whole body is a single instruction,
#     so the byte count IS the length.
#
# WHAT IS CIRCULAR: any comparison of this grammar against agx_decode.py.  The
# grammar is generated from it, so agreement is a property of the generator,
# not evidence about the ISA.  The honest figures are the UNKNOWN rate on real
# binaries and a clean `sleigh -l -e` compile.
#
# VARIABLE LENGTH: one 16-bit token per even byte position, chained with `;`.
# A constructor consumes exactly as many tokens as its form is long.  Fields are
# named for the byte and bit range they cover; none crosses a token boundary.
#
# PRIORITY: the derived decoder is first-match-wins over an ordered rule list.
# Each rule is emitted here as its set difference against all higher-priority
# rules, so every constructor below is pairwise DISJOINT from every other and
# the compiler has no ambiguity to arbitrate.
#
# MNEMONIC-LEVEL.  Operands appear only where agx_decode.py reports a field;
# the p-code is one opaque op.  No semantics are claimed.  The one exception is
# the branch: byte[3..8] is a signed byte displacement from the branch's own
# first byte, so `br` exports a real target and emits a goto.
#
# WHAT COULD NOT BE EXPRESSED (run the generator with --report for the list):
#   * A constructor cannot test a byte beyond its own length.  The derived
#     decoder selects FORM_LEN's class-3 byte[2] = 0x23 group -- four bytes --
#     on byte[4] & 0xa0, and the four aliases the flip search reaches (0x03,
#     0x0b, 0x2b) with it.  Those eight constructors drop the byte[4] test and
#     claim the form on byte[2] alone.  The two readings differ only when
#     byte[4] bit 5 is set; that does not occur in either corpus.
#   * 32 table entries are unreachable in agx_decode.py itself, shadowed by an
#     earlier branch of its own chain, and are dropped rather than emitted --
#     among them ARITH_FORM_LEN 0x59 and 0x1a, whose declared 14 and 16 bytes
#     never take effect because (byte[2] & 0x9c) == 0x18 answers 4 first.
#
# SIZE.  The disjoint-rectangle expansion is what makes this file large: the
# derived decoder's tables cross each other (byte[0] families against byte[6]
# values against byte[2]/byte[7] pairs), and a priority chain over crossing
# tables has no small conjunctive form.  Bit-level complements are collapsed by
# a Quine-McCluskey merge before emission; what is left is what is left.
# ============================================================================

define endian=little;
define alignment=2;

define space ram        type=ram_space      size=4 default;
define space device_mem type=ram_space      size=8;
define space local_mem  type=ram_space      size=4;
define space register   type=register_space size=4;

# Register banks mirror the G13 layout so the SHARED applegpu.pspec (sr0..sr124
# renames) and applegpu.cspec (u0/u2.., r0, sp, device_mem, local_mem) load
# against this variant unchanged.
define register offset=0x0000 size=4 [
%R%
];

define register offset=0x0400 size=4 [
%U%
];

define register offset=0x0600 size=4 [
%S%
];

define register offset=0x0800 size=4 [ pc sp exec_mask exec_depth ];

define pcodeop agx_op;

"""


def regblock(prefix, n, per=8):
    out = []
    for i in range(0, n, per):
        out.append("    " + " ".join(f"{prefix}{j}" for j in range(i, min(i + per, n))))
    return "\n".join(out)


def main():
    out_path = None
    report = False
    args = sys.argv[1:]
    while args:
        a = args.pop(0)
        if a == "--out":
            out_path = args.pop(0)
        elif a == "--report":
            report = True
    rules = build_rules()
    pieces = resolve(rules)
    fields, ctors = emit(pieces)
    head = (
        HEADER.replace("%R%", regblock("r", 128))
        .replace("%U%", regblock("u", 64))
        .replace("%S%", regblock("sr", 128))
    )
    text = head + fields + "\n" + "\n".join(ctors) + "\n"
    if out_path:
        with open(out_path, "w") as f:
            f.write(text.rstrip("\n") + "\n")
        sys.stderr.write(
            f"wrote {out_path}: {len(rules)} rules -> {len(ctors)} constructors\n"
        )
    else:
        sys.stdout.write(text)
    if report:
        seen = set()
        sys.stderr.write("\n--- generator notes ---\n")
        for nt in NOTES:
            if nt in seen:
                continue
            seen.add(nt)
            sys.stderr.write("  " + nt + "\n")
        sys.stderr.write(f"  ({len(NOTES)} notes, {len(seen)} distinct)\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
