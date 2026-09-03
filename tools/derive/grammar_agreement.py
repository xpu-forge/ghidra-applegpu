#!/usr/bin/env python3
"""Measure the SLEIGH grammar against the independently derived decoder.

There is no vendor oracle for this ISA, so "correct" cannot be measured
directly. What CAN be measured is agreement between two models built by
different means: the SLEIGH grammar in data/languages/, and the decoder in
tools/derive/ derived from compiler output by differential compilation.

The derived decoder is the better reference for M4-class code, and not by
assertion: it frames all thirteen real binaries end to end, and seventeen of
seventeen branch displacements written by Apple's own compiler land exactly on
the instruction boundaries it computes. That is corroboration the grammar has
never had -- neither community model decodes this code at any alignment.

CIRCULARITY. Once a grammar is generated FROM the derived tables, every number
below except the UNKNOWN and no-decode rates becomes circular: the two models
stop being independent and agreement is guaranteed by construction. The
UNKNOWN and no-decode rates stay meaningful whoever wrote the tables, because
a byte the grammar cannot decode is a fact about the grammar alone. Report the
rest as "agrees with the tables it was built from", never as validation.

WHAT IS COUNTED. A linear sweep emits one stream item per step. Items fall in
four disjoint classes, and the distinction matters because they fail
differently:

  exact        right offset, right length -- agreement
  mis-sized    right offset, wrong length -- the mnemonic may be right but the
               sweep steps to the wrong place, so it also desynchronises
               everything downstream
  mis-aligned  the offset is not an instruction boundary at all. This is the
               worst class: it is a confident-looking decode of the middle of
               some other instruction, and unlike an UNKNOWN it does not
               announce that it is wrong
  UNKNOWN      the catch-all constructor fired, 2 bytes consumed
  no-decode    sleigh produced no instruction at all

The earlier version of this tool counted the "?? <no-decode>" placeholder
lines as grammar decodes, because it only excluded text beginning "UNKNOWN".
That inflated the emitted-instruction count (505 rather than 493 on G13) and
put twelve items that decode nothing into the denominator of the boundary
rate. They are their own class here.

CASCADE. A mis-sized item at a real boundary steps the sweep into the middle
of the next instruction, and every item after it is mis-aligned until the
stream happens to land back on a boundary. So the mis-aligned count is not a
count of independent errors: it is the damage from a smaller number of length
errors. This tool reports the number of desync episodes, what started each
one, and how far each ran -- which is the difference between a broad problem
and a narrow one.
"""

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agx_decode as D  # noqa: E402
import realcov  # noqa: E402

EXACT = "exact"
MISSIZED = "mis-sized"
MISALIGNED = "mis-aligned"
UNKNOWN = "UNKNOWN"
NODECODE = "no-decode"

CLASSES = (EXACT, MISSIZED, MISALIGNED, UNKNOWN, NODECODE)


def grammar_stream(sweep_path):
    """{stem: [(offset, nbytes, text)]} from a sweep_shaders.sh output file.

    One entry per step the linear sweep took, in sweep order.
    """
    out = defaultdict(list)
    for line in Path(sweep_path).read_text().splitlines():
        parts = line.split("\t")
        if len(parts) != 2 or not parts[1].startswith("INSN "):
            continue
        f = parts[1].split()
        off = int(f[1], 16)
        hexs = f[2]
        text = " ".join(f[3:])
        if hexs == "??":
            # DumpRange emits this when sleigh returned no instruction; the
            # sweep then steps 2 bytes. It is not an emitted instruction.
            out[parts[0]].append((off, 2, text, NODECODE))
        else:
            out[parts[0]].append((off, len(hexs) // 2, text, None))
    return out


def reference(path):
    """({offset: length}, {offset: insn}, text) from the derived decoder."""
    text = realcov.text_section(path)
    if text is None:
        return None, None, None
    try:
        insns = list(D.decode(text))
    except Exception:
        return None, None, None
    return (
        {i.off: len(i.raw) for i in insns},
        {i.off: i for i in insns},
        text,
    )


def classify(items, ref):
    """Attach a class to every stream item."""
    out = []
    for off, nbytes, text, forced in items:
        if forced is not None:
            cls = forced
        elif text.startswith("UNKNOWN") or text.startswith("??"):
            cls = UNKNOWN
        elif off not in ref:
            cls = MISALIGNED
        elif ref[off] == nbytes:
            cls = EXACT
        else:
            cls = MISSIZED
        out.append((off, nbytes, text, cls))
    return out


def episodes(items, ref):
    """Desync episodes: maximal runs of items that are not on a boundary.

    Returns a list of dicts describing each run and the item that caused it.
    An episode can only begin after an item that WAS on a boundary but
    consumed the wrong number of bytes, so each episode has exactly one cause.
    """
    out = []
    run = None
    prev = None
    for off, nbytes, text, cls in items:
        aligned = off in ref
        if not aligned:
            if run is None:
                run = {
                    "start": off,
                    "items": [],
                    "cause_off": prev[0] if prev else None,
                    "cause_class": prev[3] if prev else "start-of-stream",
                    "cause_text": prev[2] if prev else "",
                    "cause_len": prev[1] if prev else 0,
                    "cause_ref_len": ref.get(prev[0]) if prev else 0,
                }
            run["items"].append((off, nbytes, cls))
        else:
            if run is not None:
                run["end"] = off
                out.append(run)
                run = None
        prev = (off, nbytes, text, cls)
    if run is not None:
        run["end"] = run["items"][-1][0] + run["items"][-1][1]
        out.append(run)
    for r in out:
        r["nitems"] = len(r["items"])
        r["nbytes"] = r["end"] - r["start"]
    return out


def measure(sweep_path, kernels):
    g = grammar_stream(sweep_path)
    per_file = {}
    for stem in sorted(g):
        ref, refi, text = reference(kernels / (stem + ".bin"))
        if ref is None:
            continue
        items = classify(g[stem], ref)
        per_file[stem] = {
            "items": items,
            "ref": ref,
            "refi": refi,
            "episodes": episodes(items, ref),
            # The sweep starts at the fixed prologue boundary, so the bytes it
            # actually covers are the section minus that prologue. Counting
            # the whole section here would understate every rate below.
            "nbytes": len(text) - realcov.ENTRY,
            "ref_insns": len(ref),
        }
    return per_file


# How each reference instruction fared, seen from the reference side. The
# stream-side classes cannot say how many real instructions were skipped over
# entirely, and that is the number a user of the disassembler feels.
SEEN_EXACT = "recovered"
SEEN_MISSIZED = "visited, wrong length"
SEEN_UNKNOWN = "visited, not decoded"
SEEN_NEVER = "never visited"

SEEN = (SEEN_EXACT, SEEN_MISSIZED, SEEN_UNKNOWN, SEEN_NEVER)


def ref_view(items, ref):
    """{offset: outcome} for every reference instruction."""
    at = {}
    for off, _nbytes, _text, cls in items:
        if off in ref:
            at[off] = cls
    out = {}
    for off in ref:
        c = at.get(off)
        if c is None:
            out[off] = SEEN_NEVER
        elif c == EXACT:
            out[off] = SEEN_EXACT
        elif c == MISSIZED:
            out[off] = SEEN_MISSIZED
        else:
            out[off] = SEEN_UNKNOWN
    return out


def summarise(per_file):
    counts = Counter()
    seen = Counter()
    seen_kind = defaultdict(Counter)
    swept = ref_insns = 0
    exact_bytes = 0
    eps = []
    causes = Counter()
    cause_bytes = Counter()
    cause_kind = Counter()
    cause_sig = Counter()
    missized_sig = Counter()
    short = long_ = 0
    for _stem, r in per_file.items():
        swept += r["nbytes"]
        ref_insns += r["ref_insns"]
        for off, nbytes, _text, cls in r["items"]:
            counts[cls] += 1
            if cls == EXACT:
                exact_bytes += nbytes
            elif cls == MISSIZED:
                if nbytes < r["ref"][off]:
                    short += 1
                else:
                    long_ += 1
        for off, outcome in ref_view(r["items"], r["ref"]).items():
            seen[outcome] += 1
            ins = r.get("refi", {}).get(off)
            seen_kind[ins.kind if ins else "?"][outcome] += 1
        for e in r["episodes"]:
            eps.append(e)
            causes[e["cause_class"]] += 1
            cause_bytes[(e["cause_class"], e["cause_len"], e["cause_ref_len"])] += 1
            ins = r.get("refi", {}).get(e["cause_off"])
            cause_kind[ins.kind if ins else "?"] += 1
            # The unit a fix is written in: one grammar rule covers one
            # (kind, opcode), whatever the operands. Counting episodes says
            # how much damage there is; counting these says how much work.
            if ins is not None:
                cause_sig[(ins.kind, ins.opcode)] += 1
                if e["cause_class"] == MISSIZED:
                    missized_sig[(ins.kind, ins.opcode, len(ins.raw))] += 1
    emitted = counts[EXACT] + counts[MISSIZED] + counts[MISALIGNED]
    return {
        "counts": dict(counts),
        "seen": seen,
        "seen_kind": seen_kind,
        "emitted": emitted,
        "stream_items": sum(counts.values()),
        "swept_bytes": swept,
        "ref_insns": ref_insns,
        "exact_bytes": exact_bytes,
        "missized_short": short,
        "missized_long": long_,
        "episodes": eps,
        "causes": causes,
        "cause_bytes": cause_bytes,
        "cause_kind": cause_kind,
        "cause_sig": cause_sig,
        "missized_sig": missized_sig,
    }


def pct(n, d):
    return 0.0 if not d else 100.0 * n / d


def report(sweep, per_file, s, quiet=False):
    print(f"=== {sweep}")
    if not quiet:
        hdr = (
            f"  {'binary':32} {'items':>6} {'exact':>6} {'missz':>6} "
            f"{'misal':>6} {'UNK':>6} {'nodec':>6}  {'desyncs':>7}"
        )
        print(hdr)
        for stem, r in sorted(per_file.items()):
            c = Counter(i[3] for i in r["items"])
            print(
                f"  {stem:32} {len(r['items']):6} {c[EXACT]:6} {c[MISSIZED]:6} "
                f"{c[MISALIGNED]:6} {c[UNKNOWN]:6} {c[NODECODE]:6}  "
                f"{len(r['episodes']):7}"
            )
    c = s["counts"]
    n = s["stream_items"]
    em = s["emitted"]
    print(
        f"  --- {n} stream items over {s['swept_bytes']} bytes; "
        f"{s['ref_insns']} reference instructions"
    )
    for cls in CLASSES:
        extra = ""
        if cls in (UNKNOWN, NODECODE):
            onb = sum(
                1
                for r in per_file.values()
                for off, _nb, _t, k in r["items"]
                if k == cls and off in r["ref"]
            )
            extra = (
                f"   [{onb} at a real boundary, {c.get(cls, 0) - onb} mid-instruction]"
            )
        print(
            f"  {cls:14} {c.get(cls, 0):5}  "
            f"({pct(c.get(cls, 0), n):5.1f}% of stream){extra}"
        )
    print(
        f"  emitted        {em:5}  of which on a real boundary "
        f"{c.get(EXACT, 0) + c.get(MISSIZED, 0):4} "
        f"({pct(c.get(EXACT, 0) + c.get(MISSIZED, 0), em):.1f}%), "
        f"also right length {c.get(EXACT, 0)} ({pct(c.get(EXACT, 0), em):.1f}%)"
    )
    print(
        f"  mis-sized split: {s['missized_short']} too short, "
        f"{s['missized_long']} too long"
    )
    # Two different UNKNOWN rates, kept apart on purpose. sweep_shaders.sh
    # prints the per-item one under the name "unknown_rate" beside a byte
    # count, which reads as a byte rate and is not one.
    undec = c.get(UNKNOWN, 0) + c.get(NODECODE, 0)
    print(
        f"  UNKNOWN+no-decode: {pct(undec, n):.1f}% of stream items, "
        f"{pct(undec * 2, s['swept_bytes']):.1f}% of bytes "
        f"({undec * 2}/{s['swept_bytes']}) -- they consume 2 bytes each, so "
        f"the item rate is the larger number"
    )
    print(
        f"  bytes inside an exactly-correct instruction: {s['exact_bytes']}/"
        f"{s['swept_bytes']} ({pct(s['exact_bytes'], s['swept_bytes']):.1f}%)"
    )
    print(f"  --- seen from the reference side, all {s['ref_insns']} real instructions")
    for k in SEEN:
        v = s["seen"].get(k, 0)
        print(f"  {k:22} {v:5}  ({pct(v, s['ref_insns']):5.1f}%)")
    print("  by derived instruction kind:")
    for kind, cc in sorted(s["seen_kind"].items(), key=lambda kv: -sum(kv[1].values())):
        tot = sum(cc.values())
        print(
            f"    {kind:12} {tot:4}  recovered {cc[SEEN_EXACT]:3}  "
            f"wrong-length {cc[SEEN_MISSIZED]:3}  not-decoded "
            f"{cc[SEEN_UNKNOWN]:3}  never-visited {cc[SEEN_NEVER]:3}"
        )

    eps = s["episodes"]
    print("  --- cascade")
    if not eps:
        print("  no desync episodes")
        return
    ni = sorted(e["nitems"] for e in eps)
    nb = sorted(e["nbytes"] for e in eps)
    offb = sum(ni)
    offcls = Counter()
    for e in eps:
        for _o, _n, cls in e["items"]:
            offcls[cls] += 1
    print(
        f"  {len(eps)} desync episodes cover {offb} off-boundary stream items "
        f"-- amplification {offb / len(eps):.1f} items per episode"
    )
    print(
        "  those off-boundary items are "
        + ", ".join(f"{v} {k}" for k, v in offcls.most_common())
    )
    print(
        f"  episode length, items: median {median(ni):.0f}  mean "
        f"{sum(ni) / len(ni):.1f}  p90 {ni[int(0.9 * (len(ni) - 1))]}  max {ni[-1]}"
    )
    print(
        f"  episode length, bytes: median {median(nb):.0f}  mean "
        f"{sum(nb) / len(nb):.1f}  p90 {nb[int(0.9 * (len(nb) - 1))]}  max {nb[-1]}"
    )
    print("  what started each episode:")
    for k, v in s["causes"].most_common():
        print(f"    {k:16} {v:4} ({pct(v, len(eps)):.1f}%)")
    print("  the length errors themselves (class, grammar length, real length):")
    for (cls, gl, rl), v in s["cause_bytes"].most_common(12):
        print(f"    {cls:12} took {gl:3} of {rl:3} bytes   x{v}")
    sig = s["cause_sig"]
    if sig:
        tot = sum(sig.values())
        top5 = sum(v for _k, v in sig.most_common(5))
        print(
            f"  concentration: {len(sig)} distinct (kind, opcode) signatures "
            f"account for all {tot} episodes; the top five cover "
            f"{pct(top5, tot):.0f}%"
        )
    ms = s["missized_sig"]
    if ms:
        print(
            f"  the {sum(ms.values())} episodes started by an emitted decode "
            f"of the wrong length come from {len(ms)} signatures:"
        )
        for (kind, op, ln), v in ms.most_common(8):
            o = "-" if op is None else hex(op)
            print(f"    {kind:10} opcode {o:6} {ln:3} bytes   x{v}")
    print("  derived kind of the instruction that was mis-measured:")
    for k, v in s["cause_kind"].most_common(12):
        print(f"    {k:14} {v:4}")
    print(
        f"  every one of the {c.get(MISALIGNED, 0)} mis-aligned emitted items "
        f"sits inside an episode, so a length-only fix -- correct length, "
        f"mnemonic unchanged -- removes all of them"
    )


def to_json(per_file, s):
    c = s["counts"]
    eps = s["episodes"]
    return {
        "stream_items": s["stream_items"],
        "swept_bytes": s["swept_bytes"],
        "ref_insns": s["ref_insns"],
        "emitted": s["emitted"],
        "counts": {k: c.get(k, 0) for k in CLASSES},
        "exact_bytes": s["exact_bytes"],
        "unknown_byte_rate": pct(
            (c.get(UNKNOWN, 0) + c.get(NODECODE, 0)) * 2, s["swept_bytes"]
        ),
        "boundary_rate": pct(c.get(EXACT, 0) + c.get(MISSIZED, 0), s["emitted"]),
        "length_rate": pct(c.get(EXACT, 0), s["emitted"]),
        "episodes": len(eps),
        "ref_side": {k: s["seen"].get(k, 0) for k in SEEN},
        "cause_signatures": len(s["cause_sig"]),
        "missized_signatures": len(s["missized_sig"]),
        "episode_items_median": median([e["nitems"] for e in eps]) if eps else 0,
        "episode_bytes_median": median([e["nbytes"] for e in eps]) if eps else 0,
        "misaligned_per_episode": (
            pct(c.get(MISALIGNED, 0), len(eps)) / 100 if eps else 0.0
        ),
        "files": {
            stem: {k: sum(1 for i in r["items"] if i[3] == k) for k in CLASSES}
            for stem, r in per_file.items()
        },
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("sweeps", nargs="+", help="sweep_shaders.sh output files")
    ap.add_argument("--json", metavar="FILE", help="write machine-readable summary")
    ap.add_argument("--quiet", action="store_true", help="totals only")
    ap.add_argument(
        "--kernels",
        default=str(Path(__file__).resolve().parents[2] / "test" / "kernels"),
        help="directory of reference .bin files",
    )
    a = ap.parse_args()
    kernels = Path(a.kernels)
    if not kernels.is_dir():
        print(f"no kernels directory: {kernels}", file=sys.stderr)
        return 2
    blob = {}
    for sweep in a.sweeps:
        per_file = measure(sweep, kernels)
        if not per_file:
            print(f"=== {sweep}\n  no usable data", file=sys.stderr)
            continue
        s = summarise(per_file)
        report(sweep, per_file, s, a.quiet)
        blob[Path(sweep).name] = to_json(per_file, s)
    if a.json:
        Path(a.json).write_text(json.dumps(blob, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
