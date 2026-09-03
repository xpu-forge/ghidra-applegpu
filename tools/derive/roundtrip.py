#!/usr/bin/env python3
"""Round-trip measurement: decode, re-encode, demand the original bytes back.

The validation channel the other scoreboards cannot provide. `realcov`,
`coverage` and `simdcov` all measure what the decoder SAID; none of them can
see what it left out, because an ignored byte costs nothing anywhere. Encoding
the decoded claims back into bytes and comparing makes every un-modelled bit a
located failure.

Three numbers, and as with realcov they are deliberately not combined:

  exact       re-encoded bytes equal the original bytes
  complete    AND every bit was placed by an established rule -- the only
              outcome that is a proof rather than a coincidence
  refused     the encoder declined: the form's layout is not established

`exact` on its own is cheatable in the obvious way -- an encoder that claimed
nothing and emitted zeros would score `exact` on every all-zero tail in the
corpus -- which is why `complete` sits beside it and why the failure listing
below is the actual output.

The failure listing is the point. It groups every mismatch by kind and by which
BYTE differs, and splits each into:

  unclaimed   the encoder placed nothing there. A field the decoder IGNORES.
  CLAIMED     the encoder placed a value and got a different one back. A field
              the decoder MISREADS, which is a contradiction rather than a gap.

Run it the way realcov is run:

    python3 tools/derive/roundtrip.py            # binaries and corpus
    python3 tools/derive/roundtrip.py --real     # the thirteen binaries only
"""

import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agx_decode as D  # noqa: E402
import agx_encode as E  # noqa: E402
import realcov  # noqa: E402

KERNELS = Path(__file__).resolve().parents[2] / "test" / "kernels"


def real_streams():
    """(name, text) for each of the thirteen genuine M4 Max binaries."""
    for p in sorted(KERNELS.glob("*_m4max.bin")):
        text = realcov.text_section(p)
        if text is not None:
            yield p.name, text


def corpus_streams(workdir):
    """(name, text) for each self-compiled corpus shader. Needs the toolchain."""
    import corpus
    import shaderbuild

    if not shaderbuild.toolchain_available():
        return
    for ty, label, expr, nbuf in corpus.all_shaders():
        try:
            text = shaderbuild.build(
                corpus.kernel(ty, expr, nbuf), f"{ty}_{label}", workdir
            )
        except shaderbuild.BuildError:
            continue
        yield f"{ty}:{label}", text


class Result:
    def __init__(self):
        self.total = Counter()
        self.exact = Counter()
        self.complete = Counter()
        self.refused = Counter()
        self.refusals = Counter()
        # kind -> byte index -> count, for bytes that differ
        self.unclaimed = defaultdict(Counter)
        self.misread = defaultdict(Counter)
        # kind -> byte index -> count, for bytes NO rule claims at all
        self.unmodelled = defaultdict(Counter)
        # bits an established rule placed, against bits in the stream
        self.bits_placed = Counter()
        self.bits_total = Counter()
        self.witness = {}
        self.notes = {}
        self.streams = 0
        self.stalls = []

    def add(self, name, insn):
        kind = insn.kind
        self.total[kind] += 1
        try:
            enc = E.encode_partial(insn)
        except E.NotEstablished as exc:
            self.refused[kind] += 1
            self.refusals[f"{kind}: {exc}"[:110]] += 1
            return
        for i, why in enc.notes.items():
            self.notes.setdefault((kind, i), why)
        data = bytes(enc.data)
        self.bits_total[kind] += 8 * len(data)
        self.bits_placed[kind] += sum(bin(k).count("1") for k in enc.known)
        for i in range(len(data)):
            if enc.known[i] != 0xFF:
                self.unmodelled[kind][i] += 1
        if data == insn.raw:
            self.exact[kind] += 1
            if enc.complete() and not enc.conflicts:
                self.complete[kind] += 1
            return
        for i in range(len(data)):
            diff = data[i] ^ insn.raw[i]
            if not diff:
                continue
            if diff & enc.known[i]:
                self.misread[kind][i] += 1
                self.witness.setdefault(
                    ("misread", kind, i),
                    (name, insn.raw.hex(" "), data.hex(" "), enc.known.hex(" ")),
                )
            if diff & ~enc.known[i] & 0xFF:
                self.unclaimed[kind][i] += 1
                self.witness.setdefault(
                    ("unclaimed", kind, i),
                    (name, insn.raw.hex(" "), data.hex(" "), enc.known.hex(" ")),
                )


def measure(streams):
    r = Result()
    for name, text in streams:
        r.streams += 1
        try:
            insns = list(D.decode(text))
        except Exception as exc:  # noqa: BLE001 -- a stall is a stall
            r.stalls.append((name, str(exc)))
            continue
        for insn in insns:
            r.add(name, insn)
    return r


def report(r, out=print):
    out(f"  streams: {r.streams}")
    if r.stalls:
        out(f"  STALLED: {len(r.stalls)}")
        for name, why in r.stalls[:5]:
            out(f"    {name}: {why}")
    out("")
    out(f"  {'kind':10} {'total':>6} {'exact':>6} {'complete':>9} {'refused':>8}")
    tot = ex = comp = ref = 0
    for kind in sorted(r.total, key=lambda k: -r.total[k]):
        n = r.total[kind]
        out(
            f"  {kind:10} {n:6} {r.exact[kind]:6} "
            f"{r.complete[kind]:9} {r.refused[kind]:8}"
        )
        tot += n
        ex += r.exact[kind]
        comp += r.complete[kind]
        ref += r.refused[kind]
    out(f"  {'ALL':10} {tot:6} {ex:6} {comp:9} {ref:8}")
    if tot:
        out("")
        out(f"  exact    : {ex}/{tot}  ({100 * ex / tot:.1f}%)")
        out(f"  complete : {comp}/{tot}  ({100 * comp / tot:.1f}%)")
        out(f"  refused  : {ref}/{tot}  ({100 * ref / tot:.1f}%)")

    placed, total = sum(r.bits_placed.values()), sum(r.bits_total.values())
    if total:
        out("")
        out("  BITS AN ESTABLISHED RULE PLACES -- the honest model coverage:")
        for kind in sorted(r.bits_total, key=lambda k: -r.bits_total[k]):
            out(
                f"    {kind:10} {r.bits_placed[kind]:7}/{r.bits_total[kind]:<7} "
                f"{100 * r.bits_placed[kind] / r.bits_total[kind]:5.1f}%"
            )
        out(f"    {'ALL':10} {placed:7}/{total:<7} {100 * placed / total:5.1f}%")

    if r.refusals:
        out("\n  refusals (the form's layout is not established):")
        for why, c in r.refusals.most_common():
            out(f"    {c:5}x  {why}")

    out("\n  FIELDS THE DECODER MISREADS -- a claimed bit came back different.")
    if not any(r.misread.values()):
        out("    none")
    for kind in sorted(r.misread):
        for i, c in sorted(r.misread[kind].items()):
            out(f"    {c:5}x  {kind} byte[{i}]")
            w = r.witness.get(("misread", kind, i))
            if w:
                out(f"           {w[0]}")
                out(f"           was {w[1]}")
                out(f"           got {w[2]}")

    out("\n  FIELDS THE DECODER IGNORES -- an unclaimed byte came back different.")
    for kind in sorted(r.unclaimed, key=lambda k: -sum(r.unclaimed[k].values())):
        out(f"    {kind}:")
        for i, c in sorted(r.unclaimed[kind].items()):
            note = r.notes.get((kind, i), "no rule reads this byte")
            out(f"      byte[{i:2}]  {c:5}x  {note}")

    out("\n  BYTES NO RULE PLACES AT ALL (whether or not they differ):")
    for kind in sorted(r.unmodelled, key=lambda k: -r.total[k]):
        idx = sorted(r.unmodelled[kind])
        silent = [i for i in idx if not r.unclaimed[kind].get(i)]
        out(
            f"    {kind:10} {len(idx)} byte positions; "
            f"{len(silent)} of them zero in every witness: {silent}"
        )


def main():
    real_only = "--real" in sys.argv
    with tempfile.TemporaryDirectory() as td:
        streams = list(real_streams())
        if not real_only:
            streams += list(corpus_streams(td))
        r = measure(streams)
    report(r)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
