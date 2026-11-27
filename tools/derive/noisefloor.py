#!/usr/bin/env python3
"""Does the decoder frame real code, or does it frame anything?

A decoder that reaches 100% on real shaders has proved nothing until you know
what it does on bytes that are not shaders. `classify()` accepts 5 of 8
low-three-bit values, so a permissive length model tiles almost any input, and
"100% framed" would then measure the sieve rather than the ISA.

This is that control. It runs the same decoder over pseudo-random bodies with
the same length distribution as the real corpus and reports the same two
figures. The gap between the two columns is the claim.

The comparison is not hypothetical. Both community models of this ISA were
measured this way on real M4 code and neither beat its own noise floor: one
consumed 58.3% of real M4 bytes against 63.9% of random bytes -- worse on real
code than on noise -- and the other scored 50.5% against 50.1%. Both reach 100%
on the generation they actually model. Any figure this project quotes should
have to survive the same test.

A SECOND, HARDER CONTROL. Random bytes are the easy case: they have no
structure at all, and a decoder that rejects them has shown only that it is not
completely permissive. The hard case is real GPU code from a DIFFERENT
generation of the same family -- byte patterns that look like plausible AGX
because they are, but which this decoder should still refuse. Mesa's AGX2
corpus is exactly that, and the encodings do not overlap: across 555 Mesa
encodings and 501 real M4 instructions not one whole encoding is shared, Mesa
has no class-3 forms where M4 has 31, M4 has no class-5 forms where Mesa has
123, and Mesa has no 14-byte instructions where M4 has 62.

It is measurably harder: the decoder consumes 7.1% of Mesa-derived bodies
against 0.3% of random ones, and frames 10 of 200 against 0 of 200. Both
numbers are far below real code, which is the claim; the gap between the two
controls is why the second one is worth having.

THIS IS A GATE, NOT A TARGET. Tuning the decoder until it rejects Mesa's corpus
would be fitting to Mesa. The
figure exists so that a change which starts accepting foreign code is noticed,
and for no other purpose.

Seeded, so the numbers are reproducible and can be pinned by a test.
"""

import os
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agx_decode as D  # noqa: E402
import realcov  # noqa: E402

SEED = 20260903


def real_bodies():
    root = Path(__file__).resolve().parents[2] / "test" / "kernels"
    out = []
    for p in sorted(root.glob("*_m4max.bin")):
        t = realcov.text_section(p)
        if t is not None:
            out.append(t)
    return out


def frame(text):
    """(framed_end_to_end, bytes_consumed) for one body."""
    n = len(text)
    done = 0
    ok = False
    try:
        insns = list(D.decode(text))
        done = sum(len(i.raw) for i in insns)
        ok = (realcov.ENTRY + done) == n and any(i.kind == "end" for i in insns)
    except Exception:  # noqa: BLE001 -- any refusal is a refusal
        pass
    return ok, done


def measure(bodies):
    framed = 0
    done = tot = 0
    for t in bodies:
        ok, d = frame(t)
        framed += ok
        done += d
        tot += max(0, len(t) - realcov.ENTRY)
    return framed, len(bodies), done, tot


def mesa_encodings():
    """Mesa's AGX2 test corpus as raw encodings, or [] if it is not available.

    The corpus is Mesa's `src/asahi/isa/test/cases.txt` (MIT, Copyright 2025
    Valve Corporation). It is not part of this repository: set MESA_DIR to the
    root of a local Mesa checkout to use it. Used here only as a negative
    control.
    """
    mesa = os.environ.get("MESA_DIR")
    if not mesa:
        return []
    path = Path(mesa) / "src" / "asahi" / "isa" / "test" / "cases.txt"
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        try:
            out.append(bytes.fromhex(parts[0]))
        except ValueError:
            pass
    return out


def foreign_bodies(sizes, n, rng, prologue):
    """n bodies of real AGX-family code from a generation this does not model.

    Built by concatenating consecutive Mesa encodings behind a genuine prologue,
    so the only thing that differs from a real body is the instruction stream
    itself.
    """
    enc = mesa_encodings()
    if not enc:
        return []
    out = []
    k = 0
    for _ in range(n):
        target = rng.choice(sizes)
        buf = bytearray(prologue)
        while len(buf) < target:
            buf += enc[k % len(enc)]
            k += 1
        out.append(bytes(buf))
    return out


def random_bodies(sizes, n, rng):
    """n pseudo-random bodies drawn from the real length distribution."""
    return [
        bytes(rng.randrange(256) for _ in range(rng.choice(sizes))) for _ in range(n)
    ]


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    real = real_bodies()
    if not real:
        print("no *_m4max.bin under test/kernels/", file=sys.stderr)
        return 1
    sizes = [len(t) for t in real]
    rng = random.Random(SEED)
    rf, rn, rd, rt = measure(real)
    nf, nn, nd, nt = measure(random_bodies(sizes, n, rng))
    fb = foreign_bodies(sizes, n, random.Random(SEED + 1), real[0][: realcov.ENTRY])
    ff, fn, fd, ft = measure(fb) if fb else (0, 0, 0, 0)
    print(f"  {'':22} {'framed end to end':>20} {'bytes consumed':>20}")
    print(
        f"  {'real M4 shader code':22} {rf}/{rn} ({100 * rf / rn:5.1f}%)"
        f"{'':>7} {rd}/{rt} ({100 * rd / rt:5.1f}%)"
    )
    if fn:
        print(
            f"  {'foreign AGX code (Mesa)':22} {ff}/{fn} ({100 * ff / fn:5.1f}%)"
            f"{'':>5} {fd}/{ft} ({100 * fd / ft:5.1f}%)"
        )
    print(
        f"  {'random bytes':22} {nf}/{nn} ({100 * nf / nn:5.1f}%)"
        f"{'':>5} {nd}/{nt} ({100 * nd / nt:5.1f}%)"
    )
    if rt and nt:
        print(
            f"\n  separation: {100 * rd / rt - 100 * nd / nt:.1f} points of byte "
            f"consumption between real code and noise"
        )
    if rt and ft:
        print(
            f"  separation: {100 * rd / rt - 100 * fd / ft:.1f} points against "
            f"FOREIGN AGX code, which is the harder of the two controls"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
