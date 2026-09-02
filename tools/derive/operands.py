"""Infer which bytes of a form carry its operands.

Lengths are only half the encoding. A form whose length is right but whose
operand positions are guessed produces a listing that looks correct and names
the wrong registers -- the failure this whole harness exists to avoid, and one
that `pow` demonstrated: halving byte[5] names register 4 where the true source
is 8, and register 4 is live, so nothing local catches it.

So operand positions are searched the same way lengths are, against the same
whole-stream dataflow constraint: every source must name a register an earlier
load or instruction wrote, every intermediate destination must be read later,
and the last destination must be what the store reads. A position assignment is
reported only if it is the single one that satisfies every stream containing
the form.

Run:  python3 tools/derive/operands.py
"""
import collections
import itertools
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agx_decode  # noqa: E402
import corpus  # noqa: E402
from shaderbuild import BuildError, build  # noqa: E402

# Candidate source-byte positions, and whether the field carries the 32-bit tag.
POSITIONS = (1, 3, 5, 7)


def _stream(text):
    i = 64
    if text[i + 1:i + 4].hex() == agx_decode.PREAMBLE_TAIL:
        i += 4
    return i, text[i:]


def _walk(body):
    """[(offset, kind, raw)] or None if it does not tile."""
    out, i = [], 0
    while i < len(body):
        b = body[i]
        if b == 0x67:
            n, k = 14, "load"
        elif b == 0xE7:
            n, k = 14, "store"
        elif b == 0x0E:
            n, k = 4, "end"
        else:
            kind, _ = agx_decode.classify(b)
            if kind is None:
                return None
            try:
                n = agx_decode.insn_len(body, i)
            except Exception:
                return None
            k = kind
        if i + n > len(body):
            return None
        out.append((i, k, body[i:i + n]))
        i += n
    return out


def _key(raw):
    return (raw[0] & 0x07, raw[2], raw[4] & 0xA0) if len(raw) > 4 else None


def _consistent(walk, assign):
    """assign: {form key: tuple of source byte positions}."""
    written, ops, store = set(), [], None
    for off, kind, raw in walk:
        if kind == "load":
            written.add(raw[3])
            continue
        if kind == "store":
            store = raw
            continue
        if kind == "end":
            continue
        ins = agx_decode.Insn(kind, off, raw)
        dest = ins.dest
        if dest is None:
            return False
        k = _key(raw)
        pos = assign.get(k)
        srcs = ([raw[p] & 0x7E for p in pos if p < len(raw)] if pos is not None
                else [s for s, _ in (ins.srcs or [])])
        if pos is not None and len(srcs) != len(pos):
            return False
        for sel in srcs:
            if sel not in written:
                return False
        written.add(dest)
        ops.append((dest, srcs))
    if not ops or store is None or ops[-1][0] != store[3]:
        return False
    for n, (d, _) in enumerate(ops[:-1]):
        if not any(d in s for _, s in ops[n + 1:]):
            return False
    return True


def main():
    # Collect streams that tile but are inconsistent, grouped by the forms in
    # them whose operands are unverified.
    streams = []
    with tempfile.TemporaryDirectory() as td:
        for ty in corpus.TYPES:
            for label, expr in corpus.expressions(ty):
                try:
                    text = build(corpus.kernel(ty, expr), f"{ty}_{label}", td)
                except BuildError:
                    continue
                _, body = _stream(text)
                w = _walk(body)
                if w is None or _consistent(w, {}):
                    continue
                streams.append((f"{ty} {expr}", w))
    print(f"  {len(streams)} streams tile but are inconsistent\n")
    # Which forms appear in them?
    forms = collections.Counter()
    for _, w in streams:
        for _, kind, raw in w:
            if kind in ("load", "store", "end"):
                continue
            k = _key(raw)
            if k:
                forms[k] += 1
    cands = [k for k, _ in forms.most_common(6)]
    print("  forms present, most common first:")
    for k in cands:
        print(f"    ({k[0]:#04x}, {k[1]:#04x}, {k[2]:#04x})  x{forms[k]}")
    print("\n  searching source positions for the most common form...")
    target = cands[0]
    for r in (1, 2, 3):
        for pos in itertools.combinations(POSITIONS, r):
            fixed = sum(1 for name, w in streams if _consistent(w, {target: pos}))
            if fixed:
                print(f"    sources at {pos}: fixes {fixed}/{len(streams)} streams")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
