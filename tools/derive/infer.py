"""Infer unestablished instruction lengths, validated semantically.

Tiling alone is not evidence here. classify() accepts 5 of the 8 possible
low-three-bit values, so most bytes look like a valid instruction start, and a
tiler with free lengths fits almost anything -- tried once over 168 streams, it
"learned" 97 forms and every one was unsupported.

So a candidate tiling is kept only if it is also semantically consistent:

  * every source names a register an earlier load or instruction actually wrote
  * every intermediate destination is read by a later instruction
  * the final destination is the register the store reads

Those are facts about dataflow that the encoding cannot manufacture, and a
wrong length breaks them almost immediately. A length is reported only when it
is the single survivor across every stream that constrains it.

Run:  python3 tools/derive/infer.py
"""
import collections
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agx_decode  # noqa: E402
import corpus  # noqa: E402
from shaderbuild import BuildError, build  # noqa: E402

CANDIDATES = (4, 6, 8, 10, 12, 14, 16)
MAX_TILINGS = 3000


def _frame(text):
    """(start_offset, stream) -- everything from the first instruction on.

    Deliberately does NOT assume loads come first. Six corpus streams put a
    load after an ALU instruction -- every `(a < b) ? c : d` -- and framing them
    as loads-then-body silently truncates the body, which is how a 10-byte form
    got recorded as 14.
    """
    i = 64
    if text[i + 1:i + 4].hex() == "a01006":
        i += 4
    return i, text[i:]


def _known_len(body, i):
    try:
        return agx_decode.insn_len(body, i)
    except Exception:
        return None


FIXED = {0x67: ("load", 14), 0xE7: ("store", 14), 0x0E: ("end", 4)}


def _tilings(body):
    out = []

    def rec(i, acc):
        if len(out) >= MAX_TILINGS:
            return
        if i == len(body):
            out.append(list(acc))
            return
        b = body[i]
        if b in FIXED:
            kind, n = FIXED[b]
            if i + n <= len(body):
                acc.append((i, kind, n))
                rec(i + n, acc)
                acc.pop()
            return
        kind, _ = agx_decode.classify(b)
        if kind is None:
            return
        n = _known_len(body, i)
        lens = (n,) if n else CANDIDATES
        for cand in lens:
            if i + cand > len(body):
                continue
            acc.append((i, kind, cand))
            rec(i + cand, acc)
            acc.pop()

    rec(0, [])
    return out


def _consistent(tiling, body):
    """Does this tiling describe a dataflow the hardware could have produced?"""
    written = set()
    insns = []
    store = None
    for off, kind, n in tiling:
        raw = body[off:off + n]
        if kind == "load":
            written.add(raw[3])
            continue
        if kind == "store":
            store = raw
            continue
        if kind == "end":
            continue
        ins = agx_decode.Insn(kind, off, raw)
        srcs = ins.srcs
        if srcs is None:
            return False
        for sel, _ in srcs:
            if sel not in written:
                return False
        if ins.dest is None:
            return False
        written.add(ins.dest)
        insns.append(ins)
    if not insns or store is None:
        return False
    if insns[-1].dest != store[3]:
        return False
    for n, a in enumerate(insns[:-1]):
        later = set()
        for b in insns[n + 1:]:
            if b.srcs:
                later |= {s for s, _ in b.srcs}
            if b.third_src is not None:
                later.add(b.third_src)
        if a.dest not in later:
            return False
    return True


def main():
    evidence = collections.defaultdict(lambda: collections.defaultdict(list))
    checked = usable = 0
    with tempfile.TemporaryDirectory() as td:
        for ty in corpus.TYPES:
            for label, expr in corpus.expressions(ty):
                try:
                    text = build(corpus.kernel(ty, expr), f"{ty}_{label}", td)
                except BuildError:
                    continue
                off, body = _frame(text)
                try:
                    list(agx_decode.decode(text))
                    continue        # already decodes; nothing to infer
                except Exception:
                    pass
                checked += 1
                good = [t for t in _tilings(body) if _consistent(t, body)]
                if not good:
                    continue
                usable += 1
                per = collections.defaultdict(set)
                for t in good:
                    for o, kind, n in t:
                        if kind in ("load", "store", "end") or _known_len(body, o):
                            continue
                        key = (body[o] & 0x07, body[o + 2], body[o + 4] & 0xA0)
                        per[key].add(n)
                for key, ns in per.items():
                    if len(ns) == 1:
                        evidence[key][next(iter(ns))].append(f"{ty} {expr}")
    print(f"  {checked} streams currently fail to decode; "
          f"{usable} admit a semantically consistent tiling\n")
    if not evidence:
        print("  no length is determined uniquely by the surviving tilings")
        return 0
    print("  lengths determined by dataflow, not merely by tiling:\n")
    for key in sorted(evidence):
        lens = evidence[key]
        if len(lens) != 1:
            print(f"    ({key[0]:#04x}, {key[1]:#04x}, {key[2]:#04x}) CONFLICT {dict(lens)}")
            continue
        n, wit = next(iter(lens.items()))
        print(f"    ({key[0]:#04x}, {key[1]:#04x}, {key[2]:#04x}): {n:2},"
              f"   # {len(wit)} stream(s): {wit[0]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
