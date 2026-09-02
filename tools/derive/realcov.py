#!/usr/bin/env python3
"""Decode measurement against REAL Apple shader binaries.

This is the honest scoreboard. `coverage.py` measures shaders this harness
compiled itself, which is a corpus of one shape -- load, arithmetic, store --
and reaching 100% there says nothing about whether the tables generalise. This
measures the thirteen genuine M4 Max binaries in test/kernels/, which the
derivation never sees.

Three numbers, reported separately and deliberately not combined:

  framed      the stream tiles from the entry offset to an end marker with
              nothing left over
  consistent  AND something wrote the register the store reads, AND every
              intermediate destination is read by a later instruction or
              deliberately overwritten
  operands    fraction of source fields naming a register something wrote

`framed` on its own is the number that is easy to cheat: a permissive length
rule tiles almost anything, because classify() accepts 5 of 8 low-three-bit
values. It is reported first because it is the headline, and the two beside it
are what make it mean something. A change that raises `framed` while dropping
`consistent` or `operands` has not decoded anything -- it has widened a sieve.
"""

import struct
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agx_decode as D  # noqa: E402

ENTRY = 64  # fixed prologue below this offset; decode() starts here


def text_section(path):
    """__TEXT,__text of a Mach-O GPU dylib, or None."""
    d = path.read_bytes()
    if len(d) < 32 or struct.unpack_from("<I", d, 0)[0] != 0xFEEDFACF:
        return None
    ncmds = struct.unpack_from("<I", d, 16)[0]
    off = 32
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<2I", d, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", d, off + 64)[0]
            so = off + 72
            for _ in range(nsects):
                sect = d[so : so + 16].rstrip(b"\0").decode()
                seg = d[so + 16 : so + 32].rstrip(b"\0").decode()
                _addr, size, offs = struct.unpack_from("<QQI", d, so + 32)
                if (seg, sect) == ("__TEXT", "__text"):
                    return d[offs : offs + size]
                so += 80
        off += sz
    return None


def measure_one(text):
    """(framed, consistent, valid_srcs, total_srcs, bytes_done, stall)."""
    n = len(text)
    insns, done, stall = [], 0, ""
    try:
        for ins in D.decode(text):
            insns.append(ins)
            done += len(ins.raw)
    except Exception as e:  # noqa: BLE001 -- any stall is a stall
        stall = str(e)
    framed = not stall and (ENTRY + done) == n and any(i.kind == "end" for i in insns)

    written = {i.raw[3] for i in insns if i.kind == "load"}
    valid = total = 0
    # Anything that is not framing or memory is a register-writing operation.
    # Deriving the set this way rather than listing kinds means a newly
    # modelled class cannot silently fall outside it: when a kind is missing
    # here its destinations never enter `written`, every later reader of that
    # register scores invalid, and the operand figure understates the decoder.
    # It also makes `consistent` stricter, since each of these destinations
    # must then be accounted for.
    ops = [i for i in insns if i.kind not in ("load", "store", "end", "preamble")]
    for i in ops:
        for s, _ in i.srcs or ():
            total += 1
            if s in written:
                valid += 1
        if i.dest is not None:
            written.add(i.dest)

    consistent = framed
    if consistent:
        store = next((i for i in insns if i.kind == "store"), None)
        if store is None or any(o.dest is None or o.srcs is None for o in ops):
            consistent = False
        else:
            writers = [i.raw[3] for i in insns if i.kind == "load"]
            writers += [o.dest for o in ops]
            if store.raw[3] not in writers:
                consistent = False
            for k, a in enumerate(ops[:-1]):
                later = set()
                for b in ops[k + 1 :]:
                    later |= {s for s, _ in b.srcs or ()}
                    if b.third_src is not None:
                        later.add(b.third_src)
                overwritten = any(
                    i.kind == "load" and i.raw[3] == a.dest and i.off > a.off
                    for i in insns
                )
                if a.dest not in later and not overwritten:
                    consistent = False
                    break
    return framed, consistent, valid, total, done, stall


def main():
    root = Path(__file__).resolve().parents[2] / "test" / "kernels"
    files = sorted(root.glob("*_m4max.bin"))
    if not files:
        print("no *_m4max.bin under test/kernels/", file=sys.stderr)
        return 1

    nf = nc = 0
    tb = td = tv = ts = 0
    blockers = Counter()
    print(f"  {'file':32} {'bytes':>6} {'framed':>7} {'cons':>5}  stall")
    for p in files:
        text = text_section(p)
        if text is None:
            print(f"  {p.name:32} not a GPU dylib")
            continue
        dec = len(text) - ENTRY
        framed, cons, v, t, done, stall = measure_one(text)
        nf += framed
        nc += cons
        tb += dec
        td += done
        tv += v
        ts += t
        if stall:
            blockers[stall.split(" at ")[0]] += 1
        print(
            f"  {p.name:32} {dec:6} {100 * done / dec if dec else 0:6.1f}% "
            f"{'yes' if cons else '  -':>5}  {stall[:44]}"
        )

    print(f"\n  fully framed     : {nf}/{len(files)}  ({100 * nf / len(files):.1f}%)")
    print(f"  and consistent   : {nc}/{len(files)}  ({100 * nc / len(files):.1f}%)")
    print(f"  bytes framed     : {td}/{tb}  ({100 * td / tb if tb else 0:.1f}%)")
    if ts:
        print(f"  sources valid    : {tv}/{ts}  ({100 * tv / ts:.1f}%)")
    if blockers:
        print("\n  stalls:")
        for k, c in blockers.most_common():
            print(f"    {c}x  {k}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
