"""Harvest verified instruction-form lengths.

Method: find shapes whose whole body between the loads and the store is a
SINGLE instruction. Then the body length is the instruction length -- no tiling,
no inference. Each candidate is then cross-checked by requiring the
instruction's destination to be the register the store reads, which is ground
truth the encoding cannot manufacture.

This exists because the alternative -- tiling streams against free lengths and
keeping whatever comes out unique -- does not work here. classify() accepts 5
of the 8 possible low-three-bit values, so most bytes look like a valid
instruction start and almost anything tiles. That approach "learned" 97 forms
from 168 streams and every one of them was unsupported.

Run:  python3 tools/derive/harvest.py
"""

import collections
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agx_decode  # noqa: E402
import corpus  # noqa: E402
from shaderbuild import BuildError, build, split  # noqa: E402

# One operation each, so the body has a chance of being one instruction.
SHAPES = {
    "float": ["a[idx] {} b[idx]".format(o) for o in "+-*"]
    + [
        "a[idx] * 2.0",
        "a[idx] + 2.0",
        "a[idx] - 2.0",
        "a[idx] * 0.5",
        "min(a[idx], b[idx])",
        "max(a[idx], b[idx])",
        "select(a[idx], b[idx], a[idx] > c[idx])",
        "a[idx] > b[idx] ? 1.0 : 0.0",
        "a[idx] < b[idx] ? 1.0 : 0.0",
        "a[idx] == b[idx] ? 1.0 : 0.0",
        "a[idx] != b[idx] ? 1.0 : 0.0",
        "a[idx] >= b[idx] ? 1.0 : 0.0",
        "a[idx] <= b[idx] ? 1.0 : 0.0",
        "step(a[idx], b[idx])",
        "sign(a[idx])",
        "fabs(a[idx])",
        "-a[idx]",
        "-fabs(a[idx])",
        "saturate(a[idx])",
        "floor(a[idx])",
        "ceil(a[idx])",
        "trunc(a[idx])",
        "rint(a[idx])",
        "rsqrt(a[idx])",
        "exp2(a[idx])",
        "log2(a[idx])",
        "sqrt(a[idx])",
        "float(int(a[idx]))",
        "fmin(a[idx], b[idx])",
        "fmax(a[idx], b[idx])",
        "copysign(a[idx], b[idx])",
        "1.0 / a[idx]",
    ],
    "half": ["a[idx] {} b[idx]".format(o) for o in "+-*"]
    + [
        "a[idx] * (half)2.0",
        "min(a[idx], b[idx])",
        "max(a[idx], b[idx])",
        "select(a[idx], b[idx], a[idx] > c[idx])",
        "a[idx] > b[idx] ? (half)1.0 : (half)0.0",
        "a[idx] == b[idx] ? (half)1.0 : (half)0.0",
        "fabs(a[idx])",
        "-a[idx]",
        "-fabs(a[idx])",
        "saturate(a[idx])",
        "floor(a[idx])",
        "ceil(a[idx])",
        "exp2(a[idx])",
        "log2(a[idx])",
        "rsqrt(a[idx])",
        "sign(a[idx])",
        "half(float(a[idx]))",
    ],
    "int": ["a[idx] {} b[idx]".format(o) for o in "+-*"]
    + [
        "a[idx] & b[idx]",
        "a[idx] | b[idx]",
        "a[idx] ^ b[idx]",
        "a[idx] << 3",
        "a[idx] >> 3",
        "a[idx] << (b[idx] & 7)",
        "a[idx] >> (b[idx] & 7)",
        "a[idx] * 3",
        "a[idx] + 7",
        "a[idx] - 7",
        "min(a[idx], b[idx])",
        "max(a[idx], b[idx])",
        "popcount(a[idx])",
        "clz(a[idx])",
        "abs(a[idx])",
        "~a[idx]",
        "-a[idx]",
        "a[idx] > b[idx] ? 1 : 0",
        "a[idx] == b[idx] ? 1 : 0",
        "a[idx] < b[idx] ? 1 : 0",
        "select(a[idx], b[idx], a[idx] > c[idx])",
        "int(float(a[idx]))",
    ],
    "uint": [
        "a[idx] & b[idx]",
        "a[idx] | b[idx]",
        "a[idx] ^ b[idx]",
        "a[idx] >> 3",
        "a[idx] << 3",
        "a[idx] >> (b[idx] & 7)",
        "popcount(a[idx])",
        "clz(a[idx])",
        "~a[idx]",
        "min(a[idx], b[idx])",
        "max(a[idx], b[idx])",
        "a[idx] > b[idx] ? 1u : 0u",
        "a[idx] == b[idx] ? 1u : 0u",
        "a[idx] + 7",
        "a[idx] * 3",
        "uint(float(a[idx]))",
        "select(a[idx], b[idx], a[idx] > c[idx])",
    ],
}

MAX_SINGLE = 14  # a single instruction has never been longer than this


def harvest(verbose=False):
    """{(class, byte[2]): (length, [witnesses])} for verified single forms."""
    found = collections.defaultdict(lambda: collections.defaultdict(list))
    with tempfile.TemporaryDirectory() as td:
        for ty, exprs in SHAPES.items():
            for ex in exprs:
                try:
                    text = build(
                        corpus.kernel(ty, ex), f"{ty}{abs(hash(ex)) % 99999}", td
                    )
                except BuildError:
                    continue
                loads, body, store = split(text)
                if not body or not store or len(body) > MAX_SINGLE:
                    continue
                kind, _ = agx_decode.classify(body[0])
                if kind is None or len(body) < 4:
                    continue
                ins = agx_decode.Insn(kind, 0, body)
                if ins.dest is None or ins.dest != store[3]:
                    continue
                # byte[2] alone does not always determine length -- class 2's
                # 0x1d is 8 for a half select and 14 for an int compare -- so
                # the key carries byte[4]'s two extension bits as well, the same
                # byte that discriminates the arithmetic forms.
                key = (body[0] & 0x07, body[2], body[4] & 0xA0)
                found[key][len(body)].append(f"{ty} {ex}")
    return found


def harvest_tails():
    """Forms established from the TAIL of a stalled stream.

    When decoding consumes a prefix and stalls with a remainder that is itself
    exactly one instruction, that remainder's length is its byte count -- and
    because it is the last instruction before the store, its destination must
    be the register the store reads. Two independent facts, neither of which
    the encoding can manufacture.

    This reaches forms that never appear alone, which is most of the integer
    and math ones.
    """
    found = collections.defaultdict(lambda: collections.defaultdict(list))
    with tempfile.TemporaryDirectory() as td:
        for ty, label, expr, nbuf in corpus.all_shaders():
            try:
                text = build(corpus.kernel(ty, expr, nbuf), f"{ty}_{label}", td)
            except BuildError:
                continue
            loads, body, store = split(text)
            if not body or not store or 0x67 in body:
                continue
            i = 0
            while i < len(body):
                try:
                    n = agx_decode.insn_len(body, i)
                except Exception:
                    break
                i += n
            else:
                continue  # decoded fully; nothing to learn
            tail = body[i:]
            if not (6 <= len(tail) <= MAX_SINGLE):
                continue
            kind, _ = agx_decode.classify(tail[0])
            if kind is None:
                continue
            ins = agx_decode.Insn(kind, 0, tail)
            if ins.dest is None or ins.dest != store[3]:
                continue
            key = (tail[0] & 0x07, tail[2], tail[4] & 0xA0)
            found[key][len(tail)].append(f"{ty} {expr}")
    return found


def main():
    found = harvest()
    for key, lens in harvest_tails().items():
        for n, wit in lens.items():
            found[key][n].extend(wit)
    agree = {k: v for k, v in found.items() if len(v) == 1}
    conflict = {k: v for k, v in found.items() if len(v) > 1}
    print("  verified single-instruction forms (class, byte[2]) -> length:\n")
    for key in sorted(agree):
        n, wit = next(iter(agree[key].items()))
        plural = "es" if len(wit) > 1 else ""
        print(
            f"    class {key[0]} byte[2]={key[1]:#04x} -> {n:2}   "
            f"({len(wit)} witness{plural}: {wit[0]})"
        )
    if conflict:
        print("\n  CONFLICTS -- byte[2] alone does not determine length here:")
        for key in sorted(conflict):
            for n, wit in sorted(conflict[key].items()):
                print(
                    f"    ({key[0]:#04x}, {key[1]:#04x}, {key[2]:#04x}) -> "
                    f"{n:2}  {wit[0]}"
                )
    else:
        print("\n  no conflicts: byte[2] determines length for every form harvested")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
