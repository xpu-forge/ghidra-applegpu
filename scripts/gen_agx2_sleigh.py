#!/usr/bin/env python3.12
# Apple GPU AGX SLEIGH constructor generator (Mesa "AGX2" model).
#
# Drives the Mesa Asahi machine-readable ISA (src/asahi/isa/AGX2.xml, parsed by
# isa.py) to emit bit-exact instruction constructors for the G15 Ghidra
# processor variant. (G16 uses a different grammar, applegpu_derived.sinc.)
#
# What "AGX2" means here: it is the name of Mesa's second-generation *model* of
# the Apple GPU ISA, not GPU generation two. It is not established to describe
# G15/G16 silicon, and the evidence is against it -- dougallj/applegpu, a
# decoder written for the G13 (A14/M1) generation only, decodes all 555
# encodings in Mesa's own AGX2 test corpus with 100% instruction-length
# agreement, and real M4-class shader code decodes under neither model. See
# docs/VALIDATION.md sections 1 and 2. The variant keeps its G15 name so the
# existing language id resolves; its ldefs description says plainly that it is
# not validated for that silicon.
#
# Why generated rather than hand-written: the AGX2 encoding is genuinely
# variable length (2..12 bytes) and many mnemonics share a low opcode byte and
# differ only in high bits (e.g. iadd vs isub at bit 27, imul at bits 36..55).
# The XML is the authoritative source for those discriminator masks; we mirror
# Mesa's match_instr() truncate-then-mask logic exactly so SLEIGH decodes byte
# for byte the same way the reference disassembler does.
#
# Output: a .sinc file of constructors. Run with python3.12 (Mesa's isa.py uses
# int.bit_count, 3.10+). Requires MESA_ISA_DIR to point at src/asahi/isa, or
# MESA_DIR at the root of a Mesa checkout.
#
# SPDX-License-Identifier: MIT  (corpus + ISA model are Mesa, MIT licensed)

import os
import sys

# ---------------------------------------------------------------------------
# Locate and import Mesa's asahi isa.py (it builds the parsed `isa` singleton).
# ---------------------------------------------------------------------------
MESA_ISA_DIR = os.environ.get("MESA_ISA_DIR") or (
    os.path.join(os.environ["MESA_DIR"], "src", "asahi", "isa")
    if os.environ.get("MESA_DIR")
    else None
)
if not MESA_ISA_DIR or not os.path.isfile(os.path.join(MESA_ISA_DIR, "isa.py")):
    sys.exit(
        "gen_agx2_sleigh: set MESA_DIR to a Mesa checkout, or MESA_ISA_DIR to its "
        "src/asahi/isa directory (isa.py and AGX2.xml are read from there)"
    )
if MESA_ISA_DIR not in sys.path:
    sys.path.insert(0, MESA_ISA_DIR)

from isa import isa  # noqa: E402  (Mesa singleton: parses AGX2.xml on import)


# ---------------------------------------------------------------------------
# Token layout -- VARIABLE LENGTH.
#
# AGX2 instructions are 2..12 bytes (always even). A SLEIGH constructor consumes
# exactly the tokens its pattern references, so to honour the variable length we
# define ONE 16-bit token per even byte position and chain only as many as the
# instruction is long:
#     w0 : bytes 0..1   w1 : bytes 2..3   ...   w5 : bytes 10..11
# A 2-byte instr references only w0 (and consumes 2 bytes); an 8-byte instr
# chains w0;w1;w2;w3 (8 bytes); etc. This mirrors the existing G13 grammar's
# instr16 + chained-extension convention, just byte-faithful to AGX2's masks.
#
# Each constructor pins the discriminator bits Mesa's exact.mask covers, mapped
# onto whichever 16-bit word holds them. We synthesise a named field per
# contiguous bit-run (within a single word) on demand.
# ---------------------------------------------------------------------------

WORD_BITS = 16
MAX_WORDS = 6  # 12 bytes


def mask_runs(mask):
    """Yield (start, length) contiguous 1-runs of `mask`, LSB first."""
    runs = []
    i = 0
    while mask >> i:
        if (mask >> i) & 1:
            j = i
            while (mask >> j) & 1:
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    return runs


def split_run_by_word(start, length):
    """Split a global bit-run into per-16-bit-word (word_idx, local_start,
    local_len) pieces so each field lives entirely inside one token."""
    pieces = []
    pos = start
    end = start + length
    while pos < end:
        w = pos // WORD_BITS
        word_end = (w + 1) * WORD_BITS
        seg_end = min(end, word_end)
        pieces.append((w, pos - w * WORD_BITS, seg_end - pos))
        pos = seg_end
    return pieces


def safe_mn(name):
    """SLEIGH-safe constructor table name fragment."""
    out = []
    for ch in name:
        if ch.isalnum() or ch == "_":
            out.append(ch)
        else:
            out.append("_")
    s = "".join(out)
    if not s or not (s[0].isalpha() or s[0] == "_"):
        s = "i_" + s
    return s


def field_name(w, ls, n):
    """Name for a field in word `w`, local bits [ls, ls+n-1]."""
    return f"w{w}_{ls}_{ls + n - 1}"


def build():
    """Return (field_defs, constructors) for all AGX2 instructions."""
    # word_idx -> set of (local_start, local_len) field runs we must define.
    word_fields = {w: set() for w in range(MAX_WORDS)}

    per_instr = []
    for order, (key, ins) in enumerate(isa.instrs.items()):
        # An instruction may have a short and a long form (length list of 2).
        # Emit one constructor per distinct byte length, pinning the length bit.
        for idx, length in enumerate(ins.length):
            if length > 2 * MAX_WORDS:
                continue
            # Mesa truncates raw to `length` bytes BEFORE masking, so high bits
            # outside the chosen length are not part of this form's match.
            trunc = (1 << (length * 8)) - 1
            eff_mask = ins.exact.mask & trunc
            eff_val = ins.exact.value & trunc

            # Pin the length bit so the short and long forms stay disjoint and
            # the right number of words gets consumed.
            if ins.length_spec is not None and len(ins.length) > 1:
                lb = ins.length_bit
                eff_mask |= 1 << lb
                if idx:
                    eff_val |= 1 << lb
                else:
                    eff_val &= ~(1 << lb)

            # Decompose mask into per-word field runs.
            constraints = {}  # word -> list of (local_start, local_len, value)
            for s, n in mask_runs(eff_mask):
                for w, ls, ln in split_run_by_word(s, n):
                    word_fields[w].add((ls, ln))
                    gbit = w * WORD_BITS + ls
                    v = (eff_val >> gbit) & ((1 << ln) - 1)
                    constraints.setdefault(w, []).append((ls, ln, v))

            per_instr.append(
                {
                    "display": ins.display.strip(),
                    "length": length,
                    "constraints": constraints,
                    "popcount": bin(eff_mask).count("1"),
                    "order": order,
                }
            )
            if len(ins.length) <= 1:
                break

    # Ensure a whole-word field exists on every word, for "consume this word but
    # do not constrain it" patterns.
    #
    # The previous idiom for that was `wN_0_0=wN_0_0`, believed to be a
    # tautology. It is not: SLEIGH evaluates the right-hand side of a pattern
    # equality as a constant, and a bare field name there evaluates to 0, so the
    # idiom silently pinned bit 0 of the word to zero. Every constructor using
    # it -- 75 of them -- therefore matched only half (or a quarter, for two
    # such words) of the encodings it was supposed to match, and the rest fell
    # through to whatever else the decision tree happened to reach. A bare field
    # reference is the idiom that actually consumes a token without
    # constraining it.
    for w in range(MAX_WORDS):
        word_fields[w].add((0, WORD_BITS))

    # Token / field definitions ---------------------------------------------
    field_lines = []
    for w in range(MAX_WORDS):
        b0 = w * 2
        field_lines.append(f"# bytes {b0}..{b0 + 1}")
        field_lines.append(f"define token w{w} ({WORD_BITS})")
        for ls, n in sorted(word_fields[w]):
            field_lines.append(f"    {field_name(w, ls, n)} = ({ls},{ls + n - 1})")
        field_lines.append(";")
        field_lines.append("")

    # Render each instruction-form's SLEIGH pattern string.
    for d in per_instr:
        words_used = (d["length"] + 1) // 2  # number of 16-bit words consumed
        word_pats = []
        for w in range(words_used):
            terms = []
            for ls, n, v in sorted(d["constraints"].get(w, [])):
                terms.append(f"{field_name(w, ls, n)}=0x{v:x}")
            if terms:
                word_pats.append(" & ".join(terms))
            else:
                # No constraint on this word but it must still be consumed:
                # name the whole-word field without an operator, which extends
                # the constructor's token span without pinning any bit.
                word_pats.append(field_name(w, 0, WORD_BITS))
        d["pat"] = " ; ".join(word_pats)

    # Collapse identical bit-patterns. AGX2 has forms (notably the 4-byte funop
    # short forms: floor/ceil/trunc/rint/rcp/rsqrt/... and others) whose
    # distinguishing high bits are truncated away at their short length, leaving
    # byte-identical patterns. Mesa's match_instr() returns the FIRST such
    # instruction in ISA order, so we keep the Mesa-earliest and drop the rest
    # (SLEIGH rejects duplicate patterns outright).
    by_pattern = {}
    for d in per_instr:
        key = (d["length"], d["pat"])
        cur = by_pattern.get(key)
        if cur is None or d["order"] < cur["order"]:
            by_pattern[key] = d
    chosen = list(by_pattern.values())

    # Emit more-specific (more pinned bits) first, then by Mesa order. This is
    # only for readability: SLEIGH does not resolve an ambiguity by source
    # order, which is exactly why the disambiguation pass below exists.
    chosen.sort(key=lambda d: (-d["popcount"], d["order"]))
    chosen = disambiguate(chosen)

    ctor_lines = []
    for d in chosen:
        ctor_lines.append(f":{d['display']} is {render_pat(d)} {{ agx2_op(); }}")

    return "\n".join(field_lines), "\n".join(ctor_lines)


def _cons_list(d):
    """Flatten a constructor's constraints to [(word, lsb, n, value)]."""
    out = []
    for w, terms in d["constraints"].items():
        for ls, n, v in terms:
            out.append((w, ls, n, v))
    return sorted(out)


def _bits(d):
    """(mask, value) over the whole instruction, as big integers."""
    mask = val = 0
    for w, ls, n, v in _cons_list(d):
        base = w * WORD_BITS + ls
        m = ((1 << n) - 1) << base
        mask |= m
        val |= (v << base) & m
    for w, ls, n, v, neg in d.get("extra", []):
        if not neg:
            base = w * WORD_BITS + ls
            m = ((1 << n) - 1) << base
            mask |= m
            val |= (v << base) & m
    return mask, val


def render_pat(d):
    """Render the SLEIGH bit pattern, including any disambiguating terms."""
    words_used = (d["length"] + 1) // 2
    extra = d.get("extra", [])
    word_pats = []
    for w in range(words_used):
        terms = []
        for ls, n, v in sorted(d["constraints"].get(w, [])):
            terms.append(f"{field_name(w, ls, n)}=0x{v:x}")
        for ew, ls, n, v, neg in extra:
            if ew != w:
                continue
            op = "!=" if neg else "="
            terms.append(f"{field_name(w, ls, n)}{op}0x{v:x}")
        if terms:
            word_pats.append(" & ".join(terms))
        else:
            word_pats.append(field_name(w, 0, WORD_BITS))
    return " ; ".join(word_pats)


def _satisfiable(d):
    """Is this constructor's pattern satisfiable by some encoding?

    Successive rounds of complement expansion can pin a field both to a value
    and away from it -- and, because AGX2 fields overlap (`w2_14_15=3` already
    forces bit 15), the contradiction is often between *different* fields. The
    check therefore works at bit level rather than per named field. SLEIGH
    rejects an unsatisfiable constructor outright ("Impossible pattern--always
    false"), and it would cover nothing anyway, so drop it here.
    """
    mask = val = 0
    for w, ls, n, v in _cons_list(d):
        base = w * WORD_BITS + ls
        fm = ((1 << n) - 1) << base
        if (mask & fm) and ((val ^ (v << base)) & mask & fm):
            return False
        mask |= fm
        val = (val & ~fm) | ((v << base) & fm)
    negs = []
    for w, ls, n, v, is_neg in d.get("extra", []):
        base = w * WORD_BITS + ls
        fm = ((1 << n) - 1) << base
        if is_neg:
            negs.append((base, fm, v))
            continue
        if (mask & fm) and ((val ^ (v << base)) & mask & fm):
            return False
        mask |= fm
        val = (val & ~fm) | ((v << base) & fm)
    for base, fm, v in negs:
        # A "not this value" term is impossible when the positives already pin
        # every bit of the field to exactly that value.
        if (mask & fm) == fm and ((val & fm) >> base) == v:
            return False
    return True


def _excludes(x, y):
    """Does x carry a `field != value` term that y's fixed bits contradict?"""
    my, vy = _bits(y)
    for w, ls, n, v, is_neg in x.get("extra", []):
        if not is_neg:
            continue
        base = w * WORD_BITS + ls
        fm = ((1 << n) - 1) << base
        if (my & fm) == fm and ((vy & fm) >> base) == v:
            return True
    return False


def _disjoint(a, b):
    """Can no encoding match both constructors?"""
    ma, va = _bits(a)
    mb, vb = _bits(b)
    if (va ^ vb) & ma & mb:
        return True
    return _excludes(a, b) or _excludes(b, a)


def disambiguate(chosen, rounds=400):
    """Make every pair of constructors either disjoint or strictly ordered.

    Mesa's reference decoder is first-match-wins over ISA order, so two forms
    may legitimately overlap: the earlier one simply takes precedence. SLEIGH
    has no such rule -- it resolves an overlap only when one pattern's fixed
    bits are a superset of the other's, and reports anything else as
    "constructor patterns cannot be distinguished", a hard error under
    `sleigh -l` and an arbitrary silent pick without it.

    Resolution splits the EARLIER form A against the bits the later form B pins
    and A does not. Writing those extra constraints c1..ck, A is replaced by

        A & c1 & ... & ck          -- now a strict superset of B, so SLEIGH
                                      prefers it exactly where Mesa would
        A & !c1
        A & c1 & !c2
        ...                        -- the rest of A, disjoint from B

    which is an exact, disjoint cover of A: no encoding is lost, none is
    claimed twice, and B keeps everything Mesa would have given it. Splitting A
    rather than subtracting A from B matters: subtracting would need the same
    expansion on the far larger B, and an approximate subtraction would leave
    encodings decoding as UNKNOWN that the reference decodes fine.
    """
    work = list(chosen)
    for _ in range(rounds):
        pair = None
        for i in range(len(work)):
            for j in range(i + 1, len(work)):
                a, b = work[i], work[j]
                if a["length"] != b["length"]:
                    continue
                if _disjoint(a, b):
                    continue
                ma, mb = _bits(a)[0], _bits(b)[0]
                if (ma & mb) == mb or (ma & mb) == ma:
                    continue  # one strictly refines the other
                pair = (i, j)
                break
            if pair:
                break
        if not pair:
            break
        i, j = pair
        a, b = work[i], work[j]
        if a["order"] > b["order"]:
            a, b = b, a
            i, j = j, i
        ma = _bits(a)[0]
        # The constraints of B that A does not already pin every bit of.
        add = []
        for w, ls, n, v in _cons_list(b):
            base = w * WORD_BITS + ls
            fm = ((1 << n) - 1) << base
            if (ma & fm) != fm:
                add.append((w, ls, n, v))
        for w, ls, n, v, is_neg in b.get("extra", []):
            if is_neg:
                continue
            base = w * WORD_BITS + ls
            fm = ((1 << n) - 1) << base
            if (ma & fm) != fm:
                add.append((w, ls, n, v))
        replacements = []
        if add:
            sup = dict(a)
            sup["extra"] = list(a.get("extra", [])) + [
                (w, ls, n, v, False) for (w, ls, n, v) in add
            ]
            if _satisfiable(sup):
                replacements.append(sup)
            for k, (w, ls, n, v) in enumerate(add):
                na = dict(a)
                na["extra"] = list(a.get("extra", []))
                for pw, pls, pn, pv in add[:k]:
                    na["extra"].append((pw, pls, pn, pv, False))
                na["extra"].append((w, ls, n, v, True))
                if _satisfiable(na):
                    replacements.append(na)
        if replacements:
            work[i : i + 1] = replacements
        else:
            # A pins nothing B does not: A is wholly inside B and Mesa's order
            # gives every shared encoding to A anyway. Drop B.
            work.pop(j)
    return work


HEADER = """# ============================================================================
# AGX2 (G15) instruction constructors -- GENERATED, DO NOT EDIT BY HAND.
#
# Source of truth: Mesa Asahi machine-readable ISA
#   src/asahi/isa/AGX2.xml  (136 instructions, MIT licensed, Valve Corp 2025)
# Generator: scripts/gen_agx2_sleigh.py  (mirrors Mesa isa.py match_instr()).
#
# This file is for the G15 Ghidra variant ONLY. It defines its own tokens
# and opcode table; the hand-written G13 grammar (applegpu_base.sinc +
# applegpu_alu.sinc ...) is a different encoding of the same ISA family and is
# intentionally NOT included by the G15 slaspec. The G16 variant does not
# include this file; it uses applegpu_derived.sinc.
#
# MNEMONIC ONLY. Each constructor pins the discriminator bits Mesa's exact.mask
# covers and renders nothing else: no operands, and one opaque p-code op. On
# Mesa's own 555-case corpus that scores 100% on base mnemonic and instruction
# length and 2% on full rendered text, the 2% being the two-byte instructions
# that have no operands. Anyone quoting the 100% should quote the 2% beside it.
#
# "AGX2" is Mesa's model name, not a GPU generation -- see docs/VALIDATION.md.
# ============================================================================

define endian=little;
define alignment=2;

define space ram        type=ram_space      size=4 default;
define space device_mem type=ram_space      size=8;
define space local_mem  type=ram_space      size=4;
define space register   type=register_space size=4;

# Registers. These mirror the G13 base bank layout so the SHARED applegpu.pspec
# (sr0..sr124 renames) and applegpu.cspec (which reference u0/u2.., r0, sp and
# the device_mem / local_mem spaces) load cleanly against the G15 variant.
define register offset=0x0000 size=4 [
    r0   r1   r2   r3   r4   r5   r6   r7
    r8   r9   r10  r11  r12  r13  r14  r15
    r16  r17  r18  r19  r20  r21  r22  r23
    r24  r25  r26  r27  r28  r29  r30  r31
    r32  r33  r34  r35  r36  r37  r38  r39
    r40  r41  r42  r43  r44  r45  r46  r47
    r48  r49  r50  r51  r52  r53  r54  r55
    r56  r57  r58  r59  r60  r61  r62  r63
    r64  r65  r66  r67  r68  r69  r70  r71
    r72  r73  r74  r75  r76  r77  r78  r79
    r80  r81  r82  r83  r84  r85  r86  r87
    r88  r89  r90  r91  r92  r93  r94  r95
    r96  r97  r98  r99  r100 r101 r102 r103
    r104 r105 r106 r107 r108 r109 r110 r111
    r112 r113 r114 r115 r116 r117 r118 r119
    r120 r121 r122 r123 r124 r125 r126 r127
];

define register offset=0x0400 size=4 [
    u0   u1   u2   u3   u4   u5   u6   u7
    u8   u9   u10  u11  u12  u13  u14  u15
    u16  u17  u18  u19  u20  u21  u22  u23
    u24  u25  u26  u27  u28  u29  u30  u31
    u32  u33  u34  u35  u36  u37  u38  u39
    u40  u41  u42  u43  u44  u45  u46  u47
    u48  u49  u50  u51  u52  u53  u54  u55
    u56  u57  u58  u59  u60  u61  u62  u63
];

define register offset=0x0600 size=4 [
    sr0   sr1   sr2   sr3   sr4   sr5   sr6   sr7
    sr8   sr9   sr10  sr11  sr12  sr13  sr14  sr15
    sr16  sr17  sr18  sr19  sr20  sr21  sr22  sr23
    sr24  sr25  sr26  sr27  sr28  sr29  sr30  sr31
    sr32  sr33  sr34  sr35  sr36  sr37  sr38  sr39
    sr40  sr41  sr42  sr43  sr44  sr45  sr46  sr47
    sr48  sr49  sr50  sr51  sr52  sr53  sr54  sr55
    sr56  sr57  sr58  sr59  sr60  sr61  sr62  sr63
    sr64  sr65  sr66  sr67  sr68  sr69  sr70  sr71
    sr72  sr73  sr74  sr75  sr76  sr77  sr78  sr79
    sr80  sr81  sr82  sr83  sr84  sr85  sr86  sr87
    sr88  sr89  sr90  sr91  sr92  sr93  sr94  sr95
    sr96  sr97  sr98  sr99  sr100 sr101 sr102 sr103
    sr104 sr105 sr106 sr107 sr108 sr109 sr110 sr111
    sr112 sr113 sr114 sr115 sr116 sr117 sr118 sr119
    sr120 sr121 sr122 sr123 sr124 sr125 sr126 sr127
];

define register offset=0x0800 size=4 [ pc sp exec_mask exec_depth ];

define pcodeop agx2_op;

"""


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else None
    fields, ctors = build()
    text = HEADER + fields + "\n\n" + ctors + "\n"
    if out_path:
        with open(out_path, "w") as f:
            # Exactly one trailing newline. `ctors` is a "\n".join, so today
            # the text already ends that way and the rstrip is a no-op -- it is
            # here so it stays a no-op. A generator that emits a trailing blank
            # line disagrees permanently with end-of-file-fixer, and every
            # regeneration then re-breaks CI.
            f.write(text.rstrip("\n") + "\n")
        n = ctors.count("\n") + 1
        sys.stderr.write(f"wrote {out_path}: {n} constructors\n")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
