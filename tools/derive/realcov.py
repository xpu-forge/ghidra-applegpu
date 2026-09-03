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


def _dests(load):
    """Every register a load writes.

    A vector load moves several consecutive registers and byte[3] names only
    the first, so counting byte[3] alone leaves the rest of them looking
    written by nothing -- which is not a fact about the decoder, it is this
    scoreboard reading one field where the instruction has a count beside it.

    Taken from the decoder's `dest_regs` where the decoder has established the
    count, and from byte[3] alone where it has not. A decoder without the
    property, or one whose count rule does not cover the form, is measured
    exactly as before: this is deliberately not a gift to any decoder, it only
    stops penalising one that decodes MORE of the instruction.
    """
    regs = getattr(load, "dest_regs", None)
    return regs if regs else (load.raw[3],)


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

    written = set()
    for i in insns:
        if i.kind == "load":
            written |= set(_dests(i))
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

    # Back edges, for the loop-aware liveness test below. A branch with a
    # negative displacement means the span between its target and itself runs
    # again, so a value defined there may legitimately be consumed by an
    # EARLIER instruction on the next iteration.
    loops = []
    for i in insns:
        if (
            i.raw[0] in (0x0F, 0x8F)
            and len(i.raw) >= 10
            and i.raw[1] in (0x00, 0x01)
            and i.raw[2] == 0x54
        ):
            raw = int.from_bytes(i.raw[3:9], "little")
            d = raw - (1 << 48) if raw >= (1 << 47) else raw
            if d < 0:
                loops.append((i.off + d, i.off))

    consistent = framed
    if consistent:
        store = next((i for i in insns if i.kind == "store"), None)
        # A form whose sources are established but whose destination is None
        # writes no general register and says so -- the barrier, the predicate
        # compare, and the atomic (whose result arrives in a following receive)
        # are each established that way. Only a form with BOTH unknown is an
        # unestablished layout. Treating "known to write nothing" as a failure
        # penalised the decoder for being precise.
        unestablished = any(o.dest is None and o.srcs is None for o in ops)
        # Not every kernel ends in a store: atomic_histogram writes its output
        # entirely through atomics, so demanding one marks a correct decode
        # inconsistent.
        has_writer = store is not None or any(i.kind == "atomic" for i in insns)
        if unestablished or not has_writer:
            consistent = False
        else:
            if store is not None:
                writers = [r for i in insns if i.kind == "load" for r in _dests(i)]
                writers += [o.dest for o in ops]
                if store.raw[3] not in writers:
                    consistent = False

            def _reads(b):
                """Registers b reads, memory operations included.

                A load reads the register holding its index; a store reads its
                index and the value it writes out. Those are the last use of
                most address arithmetic in a real kernel, so leaving memory ops
                out of the reader set marks the final index computation of
                every shader unread. Only fields the decoder has established
                are counted -- addr_src is absent on a decoder that has not
                derived it, and then nothing is claimed.
                """
                r = {s for s, _ in b.srcs or ()}
                if b.third_src is not None:
                    r.add(b.third_src)
                if b.kind in ("load", "store"):
                    a_src = getattr(b, "addr_src", None)
                    if a_src is not None:
                        r.add(a_src)
                    if b.kind == "store":
                        r.add(b.raw[3])
                return r

            for k, a in enumerate(ops[:-1]):
                if a.dest is None:
                    continue
                later = set()
                for b in insns:
                    if b.off > a.off:
                        later |= _reads(b)
                overwritten = any(
                    i.kind == "load" and a.dest in _dests(i) and i.off > a.off
                    for i in insns
                )
                looped = False
                for lo, hi in loops:
                    if lo <= a.off <= hi:
                        for b in ops:
                            if lo <= b.off < a.off:
                                rd = {s for s, _ in b.srcs or ()}
                                if b.third_src is not None:
                                    rd.add(b.third_src)
                                if a.dest in rd:
                                    looped = True
                                    break
                    if looped:
                        break
                if a.dest not in later and not overwritten and not looped:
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
