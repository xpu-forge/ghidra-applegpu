#!/usr/bin/env python3
"""Decode measurement against HIGH REGISTER PRESSURE shaders.

`coverage.py` measures a corpus that keeps two or three values live, so every
register field in it is small enough that a narrow reading of the field and a
wide one agree. These shapes keep 2 to 32 values live at once, which pushes
the allocator past register 31, past 63 and past 127 -- the three points where
the destination field in byte[0] wraps.

Three numbers, and two of them are GROUND TRUTH rather than self-consistency:

  framed        the stream tiles from the entry offset to the end marker
  destinations  destinations that equal the register the store actually reads
  sources       source fields that name the register the load actually wrote

Each shader is

    v_i = a[idx + i*S];  u_i = b[idx + i*S];   scalar loads (S prime, so the
    r_i = f(v_i, u_i);                         compiler cannot vectorise them)
    out[idx + i*S] = r_i;                      byte[3] of each memory
    o2 [idx + i*S] = v_i;                      instruction names its register
    o3 [idx + i*S] = u_i;

so the loads name v_i and u_i, the store names r_i, and the three carry the
same index register in byte[5], which pairs them without decoding the body at
all. Storing v_i and u_i as well keeps them live, so r_i cannot be allocated
on top of one of its own operands -- without that the destination equals a
source and the measurement proves nothing.

The body instruction is the unique one whose two source fields match the two
loads modulo the field width. That match uses only the low bits, which every
candidate reading agrees on, so it does not assume the answer.
"""

import importlib
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from shaderbuild import build  # noqa: E402

S = 4099  # prime stride: defeats vectorisation of the loads and the stores
LOAD, STORE = 0x67, 0xE7

CASES = [
    ("float", "{v} * {u}"),
    ("float", "{v} + {u}"),
    ("float", "{v} * {u} + {v}"),
    ("float", "fabs({v}) * {u}"),
    ("float", "saturate({v} * {u})"),
    ("float", "min({v}, {u})"),
    ("float", "max({v}, {u})"),
    ("float", "{v} < {u} ? {v} : {u}"),
    ("half", "{v} * {u}"),
    ("half", "min({v}, {u})"),
    ("int", "{v} ^ {u}"),
    ("int", "{v} & {u}"),
    ("int", "{v} + {u}"),
    ("int", "min({v}, {u})"),
    ("int", "{v} * {u}"),
    ("uint", "{v} >> ({u} & 7)"),
]
NS = (2, 4, 6, 8, 12, 16, 20, 24, 28, 32)


def kernel(n, ty, expr):
    d1 = "\n".join(f"    {ty} v{i} = a[idx + {i * S}];" for i in range(n))
    d2 = "\n".join(f"    {ty} u{i} = b[idx + {i * S}];" for i in range(n))
    op = "\n".join(
        f"    {ty} r{i} = {expr.format(v=f'v{i}', u=f'u{i}')};" for i in range(n)
    )
    s0 = "\n".join(f"    out[idx + {i * S}] = r{i};" for i in range(n))
    s2 = "\n".join(f"    o2[idx + {i * S}] = v{i};" for i in range(n))
    s3 = "\n".join(f"    o3[idx + {i * S}] = u{i};" for i in range(n))
    return f"""#include <metal_stdlib>
using namespace metal;
kernel void probe(device {ty}* out [[buffer(0)]],
                  device {ty}* o2 [[buffer(3)]],
                  device {ty}* o3 [[buffer(4)]],
                  const device {ty}* a [[buffer(1)]],
                  const device {ty}* b [[buffer(2)]],
                  uint idx [[thread_position_in_grid]]) {{
{d1}
{d2}
{op}
{s0}
{s2}
{s3}
}}
"""


def walk(D, text):
    """[(offset, bytes, kind)], anchoring on the memory instructions.

    The memory class is 14 bytes and self-identifying, so the gaps between
    accesses are tiled independently: one unresolved length in the middle of a
    stream then costs that gap rather than everything after it, which is what
    lets `destinations` be measured on a stream the decoder cannot yet frame
    end to end.
    """
    out = []
    i = 64
    if len(text) > 67 and text[65] == 0xA0 and text[67] == 0x06:
        out.append((i, text[i : i + 4], "preamble"))
        i += 4
    while i < len(text):
        if (
            i + 14 <= len(text)
            and text[i] in (LOAD, STORE)
            and text[i + 1] in (0, 1, 2, 3)
            and text[i + 2] in (0x54, 0x44)
        ):
            out.append((i, text[i : i + 14], "load" if text[i] == LOAD else "store"))
            i += 14
            continue
        if text[i : i + 4] == b"\x0e\x00\x00\x00":
            out.append((i, text[i : i + 4], "end"))
            i += 4
            continue
        try:
            n = D.insn_len(text, i)
        except Exception as e:  # noqa: BLE001 -- any refusal is a refusal
            out.append((i, text[i:], "STALL:" + str(e)))
            break
        out.append((i, text[i : i + n], "body"))
        i += n
    return out


def build_all():
    wd = tempfile.mkdtemp()
    out = []
    for ty, expr in CASES:
        for n in NS:
            try:
                out.append(build(kernel(n, ty, expr), "pressure", wd))
            except Exception:  # noqa: BLE001 -- a build failure is a skip
                pass
    return out


def measure(D, shaders):
    framed = dok = dtot = sok = stot = 0
    for text in shaders:
        items = walk(D, text)
        if any(k.startswith("STALL") for _, _, k in items):
            continue
        framed += 1
        ld, st, body = {}, {}, []
        for _off, raw, k in items:
            if k == "load":
                ld[(raw[4], raw[5])] = raw[3]
            elif k == "store":
                st[(raw[4], raw[5])] = raw[3]
            elif k == "body":
                body.append(raw)
        lb = sorted({k[0] for k in ld})
        sb = sorted({k[0] for k in st})
        if len(lb) < 2 or not sb:
            continue
        for (buf, slot), v in ld.items():
            if buf != lb[0]:
                continue
            u = ld.get((lb[1], slot))
            r = st.get((sb[0], slot))
            if u is None or r is None:
                continue
            cand = [
                b
                for b in body
                if len(b) > 3 and {b[1] & 0x7E, b[3] & 0x7E} == {v & 0x7E, u & 0x7E}
            ]
            if len(cand) != 1:
                continue
            ins = D.Insn(D.classify(cand[0][0])[0], 0, cand[0])
            if ins.dest is not None:
                dtot += 1
                dok += ins.dest == r
            srcs = {x for x, _ in (ins.srcs or ())}
            stot += 2
            sok += (v in srcs) + (u in srcs)
    return framed, len(shaders), dok, dtot, sok, stot


def main(argv):
    shaders = build_all()
    if not shaders:
        print("no Metal toolchain here", file=sys.stderr)
        return 1
    for path in argv or ["agx_decode"]:
        name = Path(path).stem
        sys.path.insert(0, str(Path(path).resolve().parent))
        D = importlib.import_module(name)
        f, tot, dok, dtot, sok, stot = measure(D, shaders)
        print(
            f"  {name:16} framed {f:3}/{tot:3}   "
            f"destinations {dok:4}/{dtot:4} "
            f"({100 * dok / dtot if dtot else 0:5.1f}%)   "
            f"sources {sok:4}/{stot:4} ({100 * sok / stot if stot else 0:5.1f}%)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
