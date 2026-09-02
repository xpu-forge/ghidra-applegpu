"""Measure decode coverage over the shader corpus, and group what fails.

Run:  python3 tools/derive/coverage.py [--verbose]

Coverage is the fraction of builds the decoder consumes end to end. The point
is not the number: it is the grouped failure list, which is the worklist. A
form that appears forty times is worth more than one that appears once, and
guessing which is which has been wrong before.
"""

import argparse
import collections
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agx_decode  # noqa: E402
import corpus  # noqa: E402
from shaderbuild import BuildError, build  # noqa: E402


def measure(types=corpus.TYPES, verbose=False):
    built = decoded = tiled = 0
    fails = collections.Counter()
    examples = {}
    unresolved = collections.Counter()
    with tempfile.TemporaryDirectory() as td:
        for ty, label, expr, nbuf in corpus.all_shaders():
            if ty in types:
                src = corpus.kernel(ty, expr, nbuf)
                try:
                    text = build(src, f"{ty}_{label}", td)
                except BuildError as e:
                    fails[f"BUILD {str(e)[:40]}"] += 1
                    continue
                built += 1
                try:
                    insns = list(agx_decode.decode(text))
                except Exception as e:
                    key = str(e)
                    key = key.split(" at ")[0] if " at " in key else key
                    fails[key[:72]] += 1
                    examples.setdefault(key[:72], (ty, label, expr))
                    continue
                # Tiling is necessary, not sufficient. classify() accepts 5 of
                # the 8 possible low-three-bit values, so most bytes look like a
                # valid instruction start; with lengths free, a tiler fits
                # almost anything. Coverage counts a build only if the decode is
                # also SEMANTICALLY consistent: the last destination is what the
                # store reads, and every intermediate destination is read by a
                # later instruction. Both are ground truth the decoder cannot
                # manufacture.
                tiled += 1
                ops = [
                    i
                    for i in insns
                    if i.kind in ("alu", "minmax", "unary", "math", "cvt")
                ]
                store = next((i for i in insns if i.kind == "store"), None)
                # A form whose operand layout is not established cannot be
                # checked; that is a gap, not a wrong decode, and conflating
                # the two hides which of the remaining work is which.
                unestablished = any(o.dest is None or o.srcs is None for o in ops)
                consistent = True
                if unestablished:
                    fails["decodes, operand layout not established"] += 1
                    examples.setdefault(
                        "decodes, operand layout not established", (ty, label, expr)
                    )
                    continue
                if ops and store is not None:
                    # The last thing to write the stored register need not be an
                    # ALU instruction. `(a < b) ? c : d` compiles to an address
                    # select: the comparisons pick a buffer and a LOAD produces
                    # the value the store reads. Requiring the final ALU
                    # destination to match failed 14 such streams on a decode
                    # that was right.
                    writers = [i.raw[3] for i in insns if i.kind == "load"]
                    writers += [o.dest for o in ops if o.dest is not None]
                    if store.raw[3] not in writers:
                        consistent = False
                    # An intermediate result must be consumed by something.
                    # A later LOAD writing the same register also settles it:
                    # the value was either read or deliberately overwritten, and
                    # the address-select shapes do the latter.
                    for n, a in enumerate(ops[:-1]):
                        if a.dest is None:
                            consistent = False
                            continue
                        later = set()
                        for b in ops[n + 1 :]:
                            if b.srcs:
                                later |= {s for s, _ in b.srcs}
                            if b.third_src is not None:
                                later.add(b.third_src)
                        overwritten = any(
                            i.kind == "load" and i.raw[3] == a.dest and i.off > a.off
                            for i in insns
                        )
                        if a.dest not in later and not overwritten:
                            consistent = False
                if not consistent:
                    fails["TILES but is semantically inconsistent"] += 1
                    examples.setdefault(
                        "TILES but is semantically inconsistent", (ty, label, expr)
                    )
                    continue
                decoded += 1
                for ins in insns:
                    if ins.kind in ("alu", "minmax", "unary", "math", "cvt"):
                        if ins.dest is None:
                            unresolved[f"{ins.kind}: no destination"] += 1
                        if ins.srcs is None:
                            unresolved[f"{ins.kind}: no sources"] += 1
                        m = ins.mnemonic
                        if "?" in m:
                            unresolved[f"mnemonic {m}"] += 1
    return built, decoded, tiled, fails, examples, unresolved


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verbose", action="store_true")
    ap.add_argument("--types", nargs="*", default=list(corpus.TYPES))
    a = ap.parse_args()
    built, decoded, tiled, fails, examples, unresolved = measure(a.types, a.verbose)
    pct = 100.0 * decoded / built if built else 0.0
    tpct = 100.0 * tiled / built if built else 0.0
    print(f"  tiles end to end : {tiled}/{built}  ({tpct:.1f}%)")
    print(f"  fully verified   : {decoded}/{built}  ({pct:.1f}%)")
    print("  verified = tiles end to end AND something wrote the register the")
    print("  store reads AND every intermediate result is read or overwritten.")
    if fails:
        print("\n  failures, most common first:")
        for k, n in fails.most_common():
            ex = examples.get(k)
            where = f"   e.g. {ex[0]} {ex[2]}" if ex else ""
            print(f"    {n:4}x  {k}{where}")
    if unresolved:
        print("\n  decoded but with unresolved fields:")
        for k, n in unresolved.most_common():
            print(f"    {n:4}x  {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
