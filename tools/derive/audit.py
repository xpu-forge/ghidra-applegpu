"""Audit the length tables against direct single-body evidence.

A length search that optimises a whole-corpus score can raise it while breaking
a form whose length is known exactly -- the body IS one instruction, so its
length is its byte count, and its destination is checked against the store.
That happened twice. This makes it detectable rather than a surprise.

Run:  python3 tools/derive/audit.py     (exit 1 if any entry is contradicted)
"""

import collections
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import agx_decode  # noqa: E402
import corpus  # noqa: E402
from harvest import SHAPES  # noqa: E402
from shaderbuild import BuildError, build, split, toolchain_available  # noqa: E402


def direct_evidence():
    """{table key: {length: witnesses}} from single-instruction bodies."""
    found = collections.defaultdict(collections.Counter)
    if not toolchain_available():
        return found
    shaders = [(ty, e) for ty, es in SHAPES.items() for e in es]
    shaders += [(ty, e) for ty, _, e, _ in corpus.all_shaders()]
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
            if not body or not store or 0x67 in body or not 6 <= len(body) <= 16:
                continue
            kind, _ = agx_decode.classify(body[0])
            if kind is None:
                continue
            ins = agx_decode.Insn(kind, 0, body)
            dest = ins.dest
            if dest is None and (body[0] & 0x07) == 7:
                dest = body[3]
            if dest is None or dest != store[3]:
                continue
            cls = body[0] & 0x07
            if cls == 7:
                found[("MATH", body[1], body[6])][len(body)] += 1
            elif cls in (2, 3):
                found[("FORM", cls, body[2], body[4] & 0xA0)][len(body)] += 1
    return found


def contradictions():
    out = []
    for key, lens in sorted(direct_evidence().items()):
        if len(lens) != 1:
            continue
        length = next(iter(lens))
        if key[0] == "MATH":
            cur = agx_decode.MATH_LEN.get((key[1], key[2]))
        else:
            cur = agx_decode.FORM_LEN.get((key[1], key[2], key[3]))
        if cur is not None and cur != length:
            out.append((key, cur, length, lens[length]))
    return out


def main():
    bad = contradictions()
    for key, cur, want, n in bad:
        ks = ",".join(f"{x:#04x}" for x in key[1:])
        print(
            f"  {key[0]} {ks}: table says {cur}, direct evidence says {want} ({n} witness)"
        )
    print(f"  {len(bad)} contradiction(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
