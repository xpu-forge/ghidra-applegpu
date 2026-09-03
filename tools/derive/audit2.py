"""Differential audit: does insn_len() itself still return the measured length?

audit.py compares the TABLES against single-instruction bodies. A rule that
runs before the tables -- a pre-key test, a fallback -- can contradict the same
evidence without touching a table entry, and audit.py would not see it. This
asks insn_len() the question directly.

The ground truth is the store. `split()` hands back exactly the bytes between
the last load and the store, and the store's byte[3] names the register the
body's final result lands in. So the measured facts about a body are: it is a
whole number of instructions, it ends where the store begins, and the LAST of
those instructions writes what the store reads.

An earlier version asserted something stronger and untrue -- that insn_len's
first answer equals len(body) -- and accepted 55 standing contradictions as
the price. Every one of the 55 was a body of two or three instructions, where
insn_len correctly returned the length of the first:

    float floor(a[idx] + b[idx])   09 05 3c 01 00 c0 | 2f 00 54 00 02 00 b0 40 02 00

and `float a[idx] + b[idx]` on its own compiles to the whole body
`09 05 1c 01 00 c0`, six bytes, byte-identical to that first tile except for
byte[2] bit 5. Eighteen of the 55 have such a one-bit twin in the corpus. The
audit was wrong, not the length rule, so the assertion is corrected here
rather than the decoder.

byte[2] bit 5 is what separates the two readings, and it is checked here as
part of the audit rather than assumed. It is the feeds-ALU flag: over the 595
bodies this walks, it is set on every tile whose result a later tile in the
same body consumes and clear on every tile that ends a body, with no exception.
A wrong length moves the tile boundaries, and the boundaries it moves to do
not carry that pattern -- which is what makes the multi-instruction case a
real check on insn_len and not merely a tiling that happens to fit.

Four ways to fail, all of them measured rather than self-consistent:

  * insn_len raises, or the walk overruns the body, or leaves a residue --
    the lengths do not add up to the bytes the compiler emitted
  * the last instruction's destination is not the register the store reads
  * a tile that ends the body carries the feeds-ALU bit, or one that does not
    end it lacks the bit
  * a tile's byte[0] names no class

On the tree this was derived against it prints 0 contradictions over 595
bodies, of which 151 are single-instruction bodies -- for those the check is
exactly the one the earlier version made. Run it before and after a change:
the list must not grow.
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


def walk(body):
    """([(offset, length)], reason) -- insn_len's tiling of `body`.

    The four trailing bytes are an end marker, so that a length rule reading
    past the last instruction sees a real byte rather than an IndexError.
    """
    i, out = 0, []
    while i < len(body):
        try:
            n = D.insn_len(body + b"\x0e\x00\x00\x00", i)
        except Exception as e:  # noqa: BLE001
            return out, f"raises at {i}: {e}"
        if n <= 0:
            return out, f"insn_len returned {n} at {i}"
        out.append((i, n))
        i += n
    if i != len(body):
        return out, f"walk overruns the body by {i - len(body)}"
    return out, None


def destination(raw, off):
    """What the instruction at `raw` writes, or None if not established."""
    kind, _ = D.classify(raw[0])
    if kind is None:
        return None
    d = D.Insn(kind, off, raw).dest
    if d is None and (raw[0] & 0x07) == 7 and len(raw) > 3:
        d = raw[3]
    return d


def main():
    if not toolchain_available():
        print("  no toolchain")
        return 0
    shaders = [(t, e) for t, es in SHAPES.items() for e in es]
    shaders += [(t, e) for t, _, e, _ in corpus.all_shaders()]
    bad = []
    n = 0
    shape = collections.Counter()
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
            # No upper bound on the body. There used to be one at 16 bytes,
            # and it hid a defect: `float sign(a[idx])` is 26 bytes and its
            # class-2 form was sized 8 where the framing demands 10.
            # Dropping it takes this from 253 bodies to 595.
            if not body or not store or 0x67 in body or len(body) < 4:
                continue
            if D.classify(body[0])[0] is None:
                continue
            n += 1
            tiles, why = walk(body)
            if why:
                bad.append((ty, expr, body.hex(" "), len(body), why))
                continue
            shape[len(tiles)] += 1
            off, ln = tiles[-1]
            last = body[off : off + ln]
            dest = destination(last, off)
            if dest is None:
                bad.append(
                    (ty, expr, body.hex(" "), len(body), f"no destination at {off}")
                )
                continue
            if dest != store[3]:
                bad.append(
                    (
                        ty,
                        expr,
                        body.hex(" "),
                        len(body),
                        f"last instruction at {off} writes {dest:#04x}, "
                        f"store reads {store[3]:#04x}",
                    )
                )
                continue
            # The feeds-ALU bit, which is what says a body does not end here.
            for j, (o, ln) in enumerate(tiles):
                raw = body[o : o + ln]
                if D.classify(raw[0])[0] != "alu" or ln < 3:
                    continue
                bit = (raw[2] >> 5) & 1
                ends = j == len(tiles) - 1
                if bit == (1 if ends else 0):
                    bad.append(
                        (
                            ty,
                            expr,
                            body.hex(" "),
                            len(body),
                            f"tile {j + 1}/{len(tiles)} at {o} "
                            f"{'ends the body' if ends else 'feeds a later tile'} "
                            f"with byte[2] bit 5 = {bit}",
                        )
                    )
                    break
    for ty, expr, hx, want, why in bad:
        print(f"  {ty:5} {expr[:36]:36} {hx}  {want} bytes, {why}")
    counts = ", ".join(f"{v} of {k}" for k, v in sorted(shape.items()))
    print(f"  {n} bodies ({counts} instructions), {len(bad)} contradicted")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
