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
    "float": ["a[idx] {} b[idx]".format(o) for o in "+-*"] + [
        "a[idx] * 2.0", "a[idx] + 2.0", "a[idx] - 2.0", "a[idx] * 0.5",
        "min(a[idx], b[idx])", "max(a[idx], b[idx])",
        "select(a[idx], b[idx], a[idx] > c[idx])",
        "a[idx] > b[idx] ? 1.0 : 0.0", "a[idx] < b[idx] ? 1.0 : 0.0",
        "a[idx] == b[idx] ? 1.0 : 0.0", "a[idx] != b[idx] ? 1.0 : 0.0",
        "a[idx] >= b[idx] ? 1.0 : 0.0", "a[idx] <= b[idx] ? 1.0 : 0.0",
        "step(a[idx], b[idx])", "sign(a[idx])",
        "fabs(a[idx])", "-a[idx]", "-fabs(a[idx])", "saturate(a[idx])",
        "floor(a[idx])", "ceil(a[idx])", "trunc(a[idx])", "rint(a[idx])",
        "rsqrt(a[idx])", "exp2(a[idx])", "log2(a[idx])", "sqrt(a[idx])",
        "float(int(a[idx]))", "fmin(a[idx], b[idx])", "fmax(a[idx], b[idx])",
        "copysign(a[idx], b[idx])", "1.0 / a[idx]",
    ],
    "half": ["a[idx] {} b[idx]".format(o) for o in "+-*"] + [
        "a[idx] * (half)2.0", "min(a[idx], b[idx])", "max(a[idx], b[idx])",
        "select(a[idx], b[idx], a[idx] > c[idx])",
        "a[idx] > b[idx] ? (half)1.0 : (half)0.0",
        "a[idx] == b[idx] ? (half)1.0 : (half)0.0",
        "fabs(a[idx])", "-a[idx]", "-fabs(a[idx])", "saturate(a[idx])",
        "floor(a[idx])", "ceil(a[idx])", "exp2(a[idx])", "log2(a[idx])",
        "rsqrt(a[idx])", "sign(a[idx])", "half(float(a[idx]))",
    ],
    "int": ["a[idx] {} b[idx]".format(o) for o in "+-*"] + [
        "a[idx] & b[idx]", "a[idx] | b[idx]", "a[idx] ^ b[idx]",
        "a[idx] << 3", "a[idx] >> 3", "a[idx] << (b[idx] & 7)",
        "a[idx] >> (b[idx] & 7)", "a[idx] * 3", "a[idx] + 7", "a[idx] - 7",
        "min(a[idx], b[idx])", "max(a[idx], b[idx])", "popcount(a[idx])",
        "clz(a[idx])", "abs(a[idx])", "~a[idx]", "-a[idx]",
        "a[idx] > b[idx] ? 1 : 0", "a[idx] == b[idx] ? 1 : 0",
        "a[idx] < b[idx] ? 1 : 0",
        "select(a[idx], b[idx], a[idx] > c[idx])", "int(float(a[idx]))",
    ],
    "uint": [
        "a[idx] & b[idx]", "a[idx] | b[idx]", "a[idx] ^ b[idx]",
        "a[idx] >> 3", "a[idx] << 3", "a[idx] >> (b[idx] & 7)",
        "popcount(a[idx])", "clz(a[idx])", "~a[idx]",
        "min(a[idx], b[idx])", "max(a[idx], b[idx])",
        "a[idx] > b[idx] ? 1u : 0u", "a[idx] == b[idx] ? 1u : 0u",
        "a[idx] + 7", "a[idx] * 3", "uint(float(a[idx]))",
        "select(a[idx], b[idx], a[idx] > c[idx])",
    ],
}

MAX_SINGLE = 14   # a single instruction has never been longer than this


def harvest(verbose=False):
    """{(class, byte[2]): (length, [witnesses])} for verified single forms."""
    found = collections.defaultdict(lambda: collections.defaultdict(list))
    with tempfile.TemporaryDirectory() as td:
        for ty, exprs in SHAPES.items():
            for ex in exprs:
                try:
                    text = build(corpus.kernel(ty, ex), f"{ty}{abs(hash(ex)) % 99999}", td)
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


def main():
    found = harvest()
    agree = {k: v for k, v in found.items() if len(v) == 1}
    conflict = {k: v for k, v in found.items() if len(v) > 1}
    print("  verified single-instruction forms (class, byte[2]) -> length:\n")
    for key in sorted(agree):
        n, wit = next(iter(agree[key].items()))
        plural = "es" if len(wit) > 1 else ""
        print(f"    class {key[0]} byte[2]={key[1]:#04x} -> {n:2}   "
              f"({len(wit)} witness{plural}: {wit[0]})")
    if conflict:
        print("\n  CONFLICTS -- byte[2] alone does not determine length here:")
        for key in sorted(conflict):
            for n, wit in sorted(conflict[key].items()):
                print(f"    ({key[0]:#04x}, {key[1]:#04x}, {key[2]:#04x}) -> "
                      f"{n:2}  {wit[0]}")
    else:
        print("\n  no conflicts: byte[2] determines length for every form harvested")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
