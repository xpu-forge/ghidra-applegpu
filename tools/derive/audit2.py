"""Differential audit: does insn_len() itself still return the measured length?

audit.py compares the TABLES against single-instruction bodies. A rule that
runs before the tables -- a pre-key test, a fallback -- can contradict the same
evidence without touching a table entry, and audit.py would not see it. This
asks insn_len() the question directly.

The absolute count is NOT zero and is not meant to be: the filter (destination
matches the store's source) also admits bodies of two instructions, where the
last one's destination is what the store reads, and insn_len correctly returns
the length of the FIRST. So this is a DIFFERENTIAL check -- run it before and
after a change, and the list must not grow. On the tree this was derived
against it prints 55 entries, and it printed the same 55 before any of these
changes.
"""

import collections
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agx_decode as D  # noqa: E402
import corpus  # noqa: E402
from harvest import SHAPES  # noqa: E402
from shaderbuild import BuildError, build, split, toolchain_available  # noqa: E402


def main():
    if not toolchain_available():
        print("  no toolchain")
        return 0
    shaders = [(t, e) for t, es in SHAPES.items() for e in es]
    shaders += [(t, e) for t, _, e, _ in corpus.all_shaders()]
    bad = []
    n = 0
    seen = collections.Counter()
    with tempfile.TemporaryDirectory() as td:
        for ty, expr in shaders:
            nbuf = 8 if "h[idx]" in expr else 4
            try:
                text = build(
                    corpus.kernel(ty, expr, nbuf), f"a{abs(hash(expr)) % 99999}", td
                )
            except BuildError:
                continue
            _, body, store = split(text)
            if not body or not store or 0x67 in body or not 4 <= len(body) <= 16:
                continue
            kind, _ = D.classify(body[0])
            if kind is None:
                continue
            ins = D.Insn(kind, 0, body)
            dest = ins.dest
            if dest is None and (body[0] & 0x07) == 7:
                dest = body[3]
            if dest is None or dest != store[3]:
                continue
            n += 1
            seen[(body[0] & 0x07, body[2])] += 1
            try:
                got = D.insn_len(body + b"\x0e\x00\x00\x00", 0)
            except Exception as e:  # noqa: BLE001
                bad.append((ty, expr, body.hex(" "), len(body), f"raises: {e}"))
                continue
            if got != len(body):
                bad.append((ty, expr, body.hex(" "), len(body), f"insn_len says {got}"))
    for ty, expr, hx, want, why in bad:
        print(f"  {ty:5} {expr[:36]:36} {hx}  want {want}, {why}")
    print(f"  {n} single-instruction bodies, {len(bad)} contradicted")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
