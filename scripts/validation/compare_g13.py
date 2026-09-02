#!/usr/bin/env python3
"""Operand-level agreement between the AppleGPU G13 grammar and the community
reference decoder (dougallj/applegpu).

Three tiers are reported, weakest normalisation first, so that a headline number
cannot be flattered by the normalisation:

  LEN    the grammar consumed the same number of bytes as the reference. No
         naming or rendering is involved. A wrong length is the worst class of
         defect: in a real code stream every later instruction is lost.
  MNEM   the mnemonic agrees after the explicit alias table below. The table
         maps *spelling* only -- each entry is a name this repo chose for an
         instruction the reference calls something else. It never maps two
         different instructions onto each other.
  EXACT  the whole rendered text agrees after normalising four pure rendering
         conventions, listed in `norm()`. Nothing that names a different
         register, a different immediate, or a different operand order is
         normalised away.

Reference text comes from dougallj/applegpu; the byte encodings come from
Mesa's Asahi AGX2 test corpus. The two projects are independent reverse
engineering efforts and agree on the instruction length of all 555 encodings,
which is why the reference is treated as an oracle here (see the report).
"""

import re
import sys
import collections
import json

# Spelling differences only. Left: this repo. Right: dougallj.
ALIAS = {
    "imad": "imadd",
    "imad.sat": "imadd.sat",
    "mov": "mov_imm",
    "mov32": "mov_imm",
    "hadd": "fadd16",
    "hmul": "fmul16",
    "hfma": "fmadd16",
    "fadd": "fadd32",
    "fmul": "fmul32",
    "ffma": "fmadd32",
    "image_write": "image_write_block",
    "local_load": "threadgroup_load",
    "local_store": "threadgroup_store",
    "local_atomic": "threadgroup_atomic",
    "ldcf": "TODO.ldcf",
}

NUM = re.compile(r"#?0x(-?)([0-9a-fA-F]+)|#?(-?)0x([0-9a-fA-F]+)|#(-?\d+)")


def canon_num(m):
    # dougallj prints a negative hex literal as `0x-27A`; this grammar prints
    # `-0x27a`. Same number, two spellings -- fold both to signed decimal.
    if m.group(2) is not None:
        return str(int(m.group(2), 16) * (-1 if m.group(1) == "-" else 1))
    if m.group(4) is not None:
        return str(int(m.group(4), 16) * (-1 if m.group(3) == "-" else 1))
    return str(int(m.group(5)))


def norm(t):
    """Normalise the four rendering conventions that differ between the two
    printers and change no operand:

      * whitespace around commas and runs of spaces;
      * the `#` immediate sigil this grammar prints and the reference does not;
      * hex vs decimal spelling of an immediate, and the two spellings of a
        negative hex literal (`0x-27A` from the reference, `-0x27a` here),
        all canonicalised to signed decimal, so `#0x10` and `16` compare equal;
      * a trailing `;` or surrounding whitespace.

    Deliberately NOT normalised: operand order, register names, modifier
    suffixes (.abs/.sat/.cache), and the condition-code operand. Those are real
    operand content; folding them away would be flattering the number.
    """
    t = t.strip().rstrip(";").strip()
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"\s*,\s*", ", ", t)
    t = NUM.sub(canon_num, t)
    return t.lower()


def mnem(t):
    t = t.strip()
    return t.split(" ")[0] if t else ""


FAMILY = [
    (
        r"^(device_load|device_store|local_load|local_store|threadgroup_|stack_|uniform_store|async_|ldcf|atomic|local_atomic)",
        "memory",
    ),
    (
        r"^(if_|else_|while_|pop_exec|jmp_|call|ret|stop|trap|nop|wait|threadgroup_barrier|memory_barrier|doorbell|signal_pix|wait_pix)",
        "control",
    ),
    (
        r"^(texture_|image_|st_tile|ld_tile|tex_state|sampler_state|iter|iterproj|sample_mask|zs_emit|block_image|st_var|no_var)",
        "texture/varying",
    ),
    (
        r"^(iadd|isub|imad|imsub|imadd|icmpsel|icmp_ballot|bfi|bfeil|extr|asr|shlhi|shrhi|asrh|bitop)",
        "integer/bitwise",
    ),
    (
        r"^(fadd|fmul|ffma|fcmpsel|fcmp_ballot|floor|ceil|trunc|roundeven|rcp|rsqrt|srsqrt|log2|exp2|sin_|dfd|funop|hadd|hmul|hfma|convert)",
        "float",
    ),
    (r"^(mov|get_sr|simd_op)", "move/special"),
]


def family(m):
    for pat, fam in FAMILY:
        if re.match(pat, m):
            return fam
    return "other"


def load_ghidra(path):
    rows = {}
    for ln in open(path):
        if not ln.startswith("CASE "):
            continue
        p = ln.rstrip("\n").split(" ", 5)
        # CASE <i> <hex> <explen> <actlen> <text>
        rows[p[2]] = (int(p[3]), int(p[4]), p[5] if len(p) > 5 else "")
    return rows


def load_ref(path):
    rows = {}
    for ln in open(path):
        hx, L, t = ln.rstrip("\n").split("\t", 2)
        rows[hx] = (int(L), t)
    return rows


def main(gpath, rpath, outjson=None):
    g = load_ghidra(gpath)
    r = load_ref(rpath)
    stats = collections.Counter()
    perfam = collections.defaultdict(collections.Counter)
    examples = collections.defaultdict(list)
    for hx, (rlen, rtext) in r.items():
        if "<<" in rtext:
            stats["REF_UNAVAILABLE"] += 1
            continue
        fam = family(mnem(rtext))
        if hx not in g:
            stats["NOT_DUMPED"] += 1
            perfam[fam]["NOT_DUMPED"] += 1
            continue
        explen, alen, gtext = g[hx]
        gm = mnem(gtext)
        gm_al = ALIAS.get(gm, gm)
        rm = mnem(rtext)
        if gtext.startswith("<no-decode>") or gm.upper() == "UNKNOWN":
            v = "UNDECODED"
        elif alen != rlen:
            v = "WRONG_LENGTH"
        elif gm_al != rm:
            v = "WRONG_MNEMONIC"
        elif norm(gm_al + gtext[len(gm) :]) == norm(rtext):
            # Compare the whole line with the mnemonic put into the reference's
            # spelling. The alias table is spelling only, so this measures the
            # operands rather than the naming choice.
            v = "EXACT"
        else:
            v = "WRONG_OPERANDS"
        stats[v] += 1
        perfam[fam][v] += 1
        if v != "EXACT" and len(examples[fam]) < 8:
            examples[fam].append((hx, rtext, gtext, v, rlen, alen))
    n = sum(stats.values())
    print(
        f"corpus: {n} encodings (Mesa AGX2 test corpus, decoded by dougallj/applegpu)\n"
    )

    def row(name, st):
        t = sum(st.values()) or 1
        okl = t - st["WRONG_LENGTH"] - st["UNDECODED"] - st["NOT_DUMPED"]
        return (
            f"  {name:<20} n={t:<5} exact={st['EXACT'] * 100 // t:>3}%  "
            f"len_ok={okl * 100 // t:>3}%  operands={st['WRONG_OPERANDS']:<4} "
            f"mnem={st['WRONG_MNEMONIC']:<4} len={st['WRONG_LENGTH']:<4} "
            f"undecoded={st['UNDECODED']:<4}"
        )

    print("OVERALL")
    print(row("all", stats))
    print("\nBY FAMILY")
    for fam, st in sorted(perfam.items(), key=lambda kv: -sum(kv[1].values())):
        print(row(fam, st))
    print("\nEXAMPLES")
    for fam, ex in sorted(examples.items()):
        print(f"  [{fam}]")
        for hx, rt, gt, v, rl, al in ex[:5]:
            print(f"    {hx:<26} {v:<15} ref({rl}B)= {rt}")
            print(f"    {'':<26} {'':<15} got({al}B)= {gt}")
    if outjson:
        json.dump(
            {
                "total": dict(stats),
                "perfam": {k: dict(v) for k, v in perfam.items()},
                "examples": {k: v[:8] for k, v in examples.items()},
            },
            open(outjson, "w"),
            indent=1,
        )


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else None)
