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
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agx_decode  # noqa: E402
import corpus  # noqa: E402
from shaderbuild import BuildError, build  # noqa: E402


# Candidate source-byte positions, and whether the field carries the 32-bit tag.
def _stream(text):
    i = 64
    if text[i + 1 : i + 4].hex() == agx_decode.PREAMBLE_TAIL:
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
        out.append((i, k, body[i : i + n]))
        i += n
    return out


def _key(raw):
    return (raw[0] & 0x07, raw[2], raw[4] & 0xA0) if len(raw) > 4 else None


SCALINGS = {"half": lambda v: v // 2, "tag": lambda v: v & 0x7E, "raw": lambda v: v}
POS = (1, 3, 4, 5, 7, 8, 9)


def _encodings():
    """Candidate source-field encodings: one or two (position, scaling) pairs."""
    single = [((p, s),) for p in POS for s in ("half", "tag", "raw")]
    pairs = [
        ((p, s1), (q, s2))
        for i, p in enumerate(POS)
        for q in POS[i + 1 :]
        for s1 in ("half", "tag")
        for s2 in ("half", "tag")
    ]
    return single + pairs


def _srcs(raw, enc):
    out = []
    for p, s in enc:
        if p >= len(raw):
            return None
        out.append(SCALINGS[s](raw[p]))
    return out


def _check(walk, enc_for):
    """Full dataflow check, with `enc_for` overriding sources per form key."""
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
        dest = (
            ins.dest
            if ins.dest is not None
            else (raw[3] if (raw[0] & 0x07) == 7 and len(raw) > 3 else None)
        )
        if dest is None:
            return False
        enc = enc_for.get(_key(raw))
        if enc is not None:
            srcs = _srcs(raw, enc)
            if srcs is None:
                return False
        else:
            srcs = [s for s, _ in (ins.srcs or [])]
        for sel in srcs:
            if sel not in written:
                return False
        written.add(dest)
        ops.append((dest, srcs))
    if not ops or store is None or ops[-1][0] != store[3]:
        return False
    for n, (d, _) in enumerate(ops[:-1]):
        if not any(d in s for _, s in ops[n + 1 :]):
            return False
    return True


def main():
    streams = []
    with tempfile.TemporaryDirectory() as td:
        for ty, label, expr, nbuf in corpus.all_shaders():
            try:
                text = build(corpus.kernel(ty, expr, nbuf), f"{ty}_{label}", td)
            except BuildError:
                continue
            _, body = _stream(text)
            w = _walk(body)
            if w is None or _check(w, {}):
                continue
            streams.append((f"{ty} {expr}", w))
    print(f"  {len(streams)} streams tile but are inconsistent")
    encs = _encodings()
    print(
        f"  searching {len(encs)} candidate source encodings, "
        f"jointly over the unverified forms in each stream\n"
    )

    # For each stream, find every assignment (over its unverified forms) that
    # makes it consistent. A form's encoding is supported only if it appears in
    # a solution for EVERY stream containing that form.
    support = collections.defaultdict(collections.Counter)
    appears = collections.Counter()
    solved = 0
    for name, w in streams:
        keys = []
        for off, kind, raw in w:
            if kind in ("load", "store", "end"):
                continue
            k = _key(raw)
            if k and k not in keys:
                keys.append(k)
        if not (1 <= len(keys) <= 2):
            continue
        for k in keys:
            appears[k] += 1
        found = []
        if len(keys) == 1:
            for e in encs:
                if _check(w, {keys[0]: e}):
                    found.append({keys[0]: e})
        else:
            for e1 in encs:
                for e2 in encs:
                    if _check(w, {keys[0]: e1, keys[1]: e2}):
                        found.append({keys[0]: e1, keys[1]: e2})
        if not found:
            continue
        solved += 1
        for k in keys:
            for sol in found:
                support[k][sol[k]] += 1
    print(f"  {solved} streams admit at least one consistent assignment\n")
    # Many candidate encodings are indistinguishable on this evidence: if the
    # byte they read is 0 in every witness, raw, halved and tagged all agree.
    # Group encodings by the source-sets they actually produce, so a form counts
    # as determined only when one BEHAVIOUR survives, not one spelling of it.
    witness = collections.defaultdict(list)
    for _, w in streams:
        for _, kind, raw in w:
            if kind in ("load", "store", "end"):
                continue
            k = _key(raw)
            if k:
                witness[k].append(raw)

    print("  encodings supported in every stream where the form appears,")
    print("  grouped by the operands they actually produce:\n")
    for k in sorted(support, key=lambda k: -appears[k]):
        best = [e for e, n in support[k].items() if n >= appears[k]]
        if not best:
            continue
        groups = collections.defaultdict(list)
        for e in best:
            sig = tuple(tuple(_srcs(r, e) or ()) for r in witness[k])
            groups[sig].append(e)
        verdict = "DETERMINED" if len(groups) == 1 else f"{len(groups)} behaviours"
        print(
            f"    ({k[0]:#04x}, {k[1]:#04x}, {k[2]:#04x})  x{appears[k]:<3} {verdict}"
        )
        for sig, es in sorted(groups.items(), key=lambda g: -len(g[1]))[:2]:
            desc = " | ".join(
                " + ".join(f"byte[{p}]/{sc}" for p, sc in e)
                for e in sorted(es, key=lambda e: (len(e), e))[:3]
            )
            print(f"        {desc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
