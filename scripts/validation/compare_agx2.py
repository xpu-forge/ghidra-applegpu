#!/usr/bin/env python3
"""Agreement between the generated AGX2 grammar and Mesa's own reference text.

This is a transcription check, not an independent validation: the grammar is
generated from Mesa's AGX2.xml and compared against Mesa's own test corpus, so
what it measures is whether the SLEIGH translation of Mesa's model decodes the
same way Mesa's model does. It says nothing about whether Mesa's model is right
about the silicon, and nothing at all about G15/G16-era hardware.

Three tiers, as for the G13 comparison: byte length, base mnemonic, full text.
The AGX2 grammar renders no operands at all, so the full-text tier is expected
to be 0% and is reported to make that explicit rather than leaving it implied.
"""

import sys
import collections


def load_ghidra(path):
    rows = {}
    for ln in open(path):
        if not ln.startswith("CASE "):
            continue
        p = ln.rstrip("\n").split(" ", 5)
        rows[p[2]] = (int(p[3]), int(p[4]), p[5] if len(p) > 5 else "")
    return rows


def main(gpath, corpus):
    g = load_ghidra(gpath)
    st = collections.Counter()
    miss = collections.Counter()
    for ln in open(corpus):
        ln = ln.rstrip("\n")
        if not ln.strip():
            continue
        hx = ln.split(" ")[0]
        ref = ln[len(hx) :].strip()
        rm = ref.split(" ")[0]
        rlen = len(hx) // 2
        if hx not in g:
            st["NOT_DUMPED"] += 1
            continue
        _, alen, gtext = g[hx]
        gm = gtext.split(" ")[0] if gtext else ""
        st["n"] += 1
        if gtext.startswith("<no-decode>") or gm.upper() == "UNKNOWN":
            st["UNDECODED"] += 1
            miss[(rm, "UNKNOWN")] += 1
            continue
        if alen == rlen:
            st["LEN_OK"] += 1
        else:
            miss[(rm, "len%d!=%d" % (alen, rlen))] += 1
        if gm == rm:
            st["MNEM_OK"] += 1
        else:
            miss[(rm, gm)] += 1
        if gtext.strip() == ref.strip():
            st["EXACT"] += 1
    n = st["n"] or 1
    print(f"corpus: {st['n']} cases")
    print(f"  length agreement : {st['LEN_OK']:>3}/{n}  ({st['LEN_OK'] * 100 // n}%)")
    print(f"  base mnemonic    : {st['MNEM_OK']:>3}/{n}  ({st['MNEM_OK'] * 100 // n}%)")
    print(f"  full text        : {st['EXACT']:>3}/{n}  ({st['EXACT'] * 100 // n}%)")
    print(f"  undecoded        : {st['UNDECODED']}")
    if miss:
        print("\n  top disagreements (reference -> got):")
        for (r, gt), c in miss.most_common(15):
            print(f"    {r:<24} -> {gt:<24} {c}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
