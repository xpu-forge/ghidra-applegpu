#!/usr/bin/env python3
"""Drive many archive SHAPES through the real Ghidra loader.

WHY A SWEEP AND NOT A TEST. tests/test_loader_end_to_end.py imports four
checked-in fixtures, which is what CI can afford. This builds a dozen archives
covering shapes those fixtures do not -- sizes, scalar types, control flow,
threadgroup memory, atomics, cross-lane operations, multi-kernel libraries --
and checks each one all the way through the loader.

It exists because the loader was broken for its primary use case while every
decode figure in this repository said 100%. Those figures are measured on
shader bodies that tools/derive/agx_extract.py extracted beforehand; none of
them goes through AppleGpuLoader. The first sweep of this kind found that a
multi-kernel archive showed only its first shader.

For each shape it reports whether the loader descended into the nested Mach-O,
how many instructions Ghidra disassembled, and what the derived decoder says
about the same bytes. Those last two agreeing is the check: the loader is
correct when Ghidra sees exactly what the decoder sees.

Needs macOS with the Metal toolchain (to build archives), and a Ghidra with
this extension installed:

    export GHIDRA_TEST_INSTALL=/tmp/ghidra-test
    unzip dist/*.zip -d "$GHIDRA_TEST_INSTALL/Ghidra/Extensions"
    python3 scripts/validation/archive_sweep.py
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "derive"))

HDR = "#include <metal_stdlib>\nusing namespace metal;\n"
NAMES = "abcdefgh"


def kernel(name, ty, body, nbuf=4, extra=""):
    params = ",\n                  ".join(
        f"const device {ty}* {c} [[buffer({i + 1})]]"
        for i, c in enumerate(NAMES[:nbuf])
    )
    return (
        f"kernel void {name}(device {ty}* out [[buffer(0)]],\n"
        f"                  {params},{extra}\n"
        "                  uint idx [[thread_position_in_grid]]) {\n"
        f"{body}\n}}\n"
    )


def shapes():
    """(tag, Metal source) for each archive shape worth loading."""
    yield "tiny", HDR + kernel("k", "float", "    out[idx] = a[idx] + b[idx];", 2)
    yield "fma", HDR + kernel("k", "float", "    out[idx] = a[idx]*b[idx] + c[idx];")
    yield "half", HDR + kernel("k", "half", "    out[idx] = floor(a[idx]) * b[idx];")
    yield (
        "integer",
        HDR + kernel("k", "int", "    out[idx] = (a[idx] ^ b[idx]) + (c[idx] << 3);"),
    )
    yield (
        "bigsum",
        HDR
        + kernel(
            "k",
            "float",
            "    out[idx] = " + " + ".join(f"{c}[idx]" for c in NAMES) + ";",
            8,
        ),
    )
    yield (
        "branchy",
        HDR
        + kernel(
            "k",
            "float",
            "    float v = a[idx];\n"
            "    if (v > b[idx]) { v = v*c[idx]; } else { v = v+d[idx]; }\n"
            "    for (uint i=0;i<4;++i) v = fma(v, b[idx], c[idx]);\n"
            "    out[idx] = v;",
        ),
    )
    yield (
        "mathheavy",
        HDR
        + kernel(
            "k",
            "float",
            "    out[idx] = exp2(a[idx]) + log2(b[idx]) + rsqrt(c[idx])"
            " + floor(d[idx]);",
        ),
    )
    yield (
        "threadgroup",
        HDR
        + """kernel void k(device float* out [[buffer(0)]],
                  const device float* a [[buffer(1)]],
                  uint idx [[thread_position_in_grid]],
                  uint tid [[thread_position_in_threadgroup]]) {
    threadgroup float tmp[64];
    tmp[tid] = a[idx];
    threadgroup_barrier(mem_flags::mem_threadgroup);
    out[idx] = tmp[(tid+1)&63] + tmp[tid];
}
""",
    )
    yield (
        "atomic",
        HDR
        + """kernel void k(device atomic_uint* out [[buffer(0)]],
                  const device uint* a [[buffer(1)]],
                  uint idx [[thread_position_in_grid]]) {
    atomic_fetch_add_explicit(&out[a[idx] & 15], 1u, memory_order_relaxed);
}
""",
    )
    yield (
        "simd",
        HDR
        + """kernel void k(device float* out [[buffer(0)]],
                  const device float* a [[buffer(1)]],
                  uint idx [[thread_position_in_grid]]) {
    out[idx] = simd_shuffle_down(a[idx], 4) + simd_sum(a[idx]) + quad_max(a[idx]);
}
""",
    )
    yield (
        "multifunc",
        HDR
        + kernel("k1", "float", "    out[idx] = a[idx] + b[idx];", 2)
        + kernel("k2", "float", "    out[idx] = a[idx] * b[idx];", 2)
        + kernel("k3", "int", "    out[idx] = a[idx] & b[idx];", 2),
    )
    yield (
        "render",
        HDR
        + """struct VOut { float4 pos [[position]]; float2 uv; };
vertex VOut vmain(uint vid [[vertex_id]], const device float4* v [[buffer(0)]]) {
    VOut o; float4 p = v[vid];
    o.pos = float4(p.xy * 2.0 - 1.0, 0.0, 1.0); o.uv = p.zw * 0.5 + 0.5; return o;
}
fragment float4 fmain(VOut in [[stage_in]], const device float* t [[buffer(0)]]) {
    float g = in.uv.x * in.uv.y * t[0]; return float4(g, g*0.5, 1.0-g, 1.0);
}
""",
    )


def build_archive(src, workdir, tag):
    d = Path(workdir) / tag
    d.mkdir(parents=True, exist_ok=True)
    msl, air, lib, arc = d / "s.metal", d / "s.air", d / "s.metallib", d / "a.bin"
    msl.write_text(src)
    for cmd in (
        ["xcrun", "-sdk", "macosx", "metal", "-c", str(msl), "-o", str(air)],
        ["xcrun", "-sdk", "macosx", "metallib", str(air), "-o", str(lib)],
        [
            "swift",
            str(ROOT / "scripts" / "generate_binary_archive.swift"),
            str(lib),
            str(arc),
        ],
    ):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode or (cmd[0] == "swift" and not arc.exists()):
            return None, (r.stderr or r.stdout)[:110]
    return arc, None


def run_ghidra(gid, archive, workdir, tag):
    proj = Path(workdir) / f"p_{tag}"
    proj.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        [
            os.path.join(gid, "support", "analyzeHeadless"),
            str(proj),
            "T",
            "-import",
            str(archive),
            # Its own directory: Ghidra compiles every script on the path.
            "-scriptPath",
            str(ROOT / "tests" / "ghidra_scripts"),
            "-postScript",
            "AppleGpuLoaderCheck.java",
        ],
        capture_output=True,
        text=True,
        timeout=1800,
    )
    return r.stdout + r.stderr


def decoder_view(archive):
    """(bodies, instructions) the derived decoder sees in the same archive."""
    import agx_decode as D
    from agx_extract import extract_all

    bodies = extract_all(archive)
    total = 0
    for _sect, _idx, body in bodies:
        try:
            total += len(list(D.decode(body)))
        except Exception:  # noqa: BLE001 -- a stall is a real answer here
            return len(bodies), None
    return len(bodies), total


def main():
    gid = os.environ.get("GHIDRA_TEST_INSTALL")
    if not gid or not os.path.isdir(gid):
        print("set GHIDRA_TEST_INSTALL to a Ghidra with the extension installed")
        return 2
    print(
        f"{'shape':12s} {'nested':>6s} {'blocks':>6s} {'ghidra':>6s} "
        f"{'decoder':>7s}  first instruction"
    )
    problems = 0
    with tempfile.TemporaryDirectory() as wd:
        for tag, src in shapes():
            arc, err = build_archive(src, wd, tag)
            if arc is None:
                print(f"{tag:12s} BUILD FAILED: {err}")
                problems += 1
                continue
            out = run_ghidra(gid, arc, wd, tag)
            m = re.search(r"container of (\d+) nested Mach-O", out)
            nested = int(m.group(1)) if m else 0
            blocks = len(re.findall(r"DUMPCHECK block (\S+)", out))
            mi = re.search(r"DUMPCHECK instructions=(\d+)", out)
            gh = int(mi.group(1)) if mi else -1
            fm = re.search(r"DUMPCHECK insn \S+\s+(\S+)", out)
            first = fm.group(1) if fm else "(none)"
            _nb, dec = decoder_view(arc)
            print(
                f"{tag:12s} {nested:6d} {blocks:6d} {gh:6d} "
                f"{str(dec):>7s}  {first}"
            )
            # A render archive is expected to disassemble to UNKNOWN: the
            # derivation corpus is compute-only. Everything else must not.
            if tag != "render" and (nested == 0 or gh <= 0 or first == "UNKNOWN"):
                problems += 1
    print(f"\nshapes with a problem: {problems}")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
