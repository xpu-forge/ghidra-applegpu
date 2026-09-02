#!/usr/bin/env python3
"""Derive AGX encodings by minimal-pair differential compilation.

The method, and why it is this and not disassembly: Apple ships no GPU
disassembler, so there is nothing to decode a word *against*. What we do have
is the compiler. So instead of decoding a word and checking it, we emit a known
instruction and observe which bits move.

Compile two shaders that differ in exactly one semantic element -- `a + b`
against `a - b`, `float` against `half`, `r0` against `r1` -- and diff the
resulting instruction stream. The bits that changed encode that element, and
nothing else did. Repeat across the operand space and the field map falls out.

Usage (on Apple Silicon, Xcode installed):

    python3 tools/derive/minpair.py probe probes/fadd_vs_fmul.yaml
    python3 tools/derive/minpair.py sweep  probes/src_reg.yaml
    python3 tools/derive/minpair.py report

Each run appends to derived/provenance.jsonl -- one record per established
fact, carrying the experiment that established it. That file is the evidence
trail; a claim without a record in it is not a claim.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agx_extract import extract_text, ExtractError  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
DERIVED = REPO / "derived"
PROV = DERIVED / "provenance.jsonl"


# ---------------------------------------------------------------- compilation


@dataclass
class Build:
    """One compiled shader: its source, and the native instruction bytes."""

    name: str
    source: str
    sha: str
    text: bytes  # native AGX bytes from __TEXT,__compute
    ok: bool
    error: str = ""


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def compile_shader(src: str, name: str, workdir: Path, arch: str) -> Build:
    """metal -> air -> metallib -> MTLBinaryArchive -> native AGX bytes.

    The metallib stage yields AIR (LLVM bitcode), not machine code; only the
    binary-archive step run against a real device produces native AGX. That is
    the step that requires this to run on Apple Silicon.
    """
    sha = hashlib.sha256(src.encode()).hexdigest()[:12]
    d = workdir / f"{name}.{sha}"
    d.mkdir(parents=True, exist_ok=True)
    msl, air, lib = d / "s.metal", d / "s.air", d / "s.metallib"
    msl.write_text(src)

    r = _run(["xcrun", "-sdk", "macosx", "metal", "-c", str(msl), "-o", str(air)])
    if r.returncode:
        return Build(name, src, sha, b"", False, f"metal: {r.stderr.strip()[:400]}")
    r = _run(["xcrun", "-sdk", "macosx", "metallib", str(air), "-o", str(lib)])
    if r.returncode:
        return Build(name, src, sha, b"", False, f"metallib: {r.stderr.strip()[:400]}")

    # native code: drive MTLBinaryArchive, then pull __TEXT,__compute back out
    archive = d / "s.bin"
    swift = REPO / "scripts" / "generate_binary_archive.swift"
    r = _run(["swift", str(swift), str(lib), str(archive)])
    if r.returncode or not archive.exists():
        return Build(name, src, sha, b"", False, f"archive: {r.stderr.strip()[:400]}")

    # The outer __TEXT,__compute is a nested Mach-O, not instructions; the code
    # is __TEXT,__text inside it, selected on S_ATTR_PURE_INSTRUCTIONS rather
    # than on section name (four metadata sections are also called __compute).
    try:
        text = extract_text(archive)
    except ExtractError as e:
        return Build(name, src, sha, b"", False, f"extract: {e}")
    return Build(name, src, sha, text, True)


# ------------------------------------------------------------------ diffing


def bit_delta(a: bytes, b: bytes) -> list[int]:
    """Indices of bits that differ, LSB-of-byte-0 = bit 0."""
    out = []
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else 0
        y = b[i] if i < len(b) else 0
        d = x ^ y
        while d:
            low = d & -d
            out.append(i * 8 + low.bit_length() - 1)
            d ^= low
    return out


def align_and_diff(a: bytes, b: bytes, window: int = 64) -> dict:
    """Find the smallest region that differs.

    The compiler may place the instruction of interest at a different offset in
    the two builds (different constant pools, scheduling). So instead of a raw
    byte diff, find the longest common prefix and suffix and report only the
    span between them -- that span is where the semantic change landed.
    """
    n = min(len(a), len(b))
    p = 0
    while p < n and a[p] == b[p]:
        p += 1
    s = 0
    while s < n - p and a[len(a) - 1 - s] == b[len(b) - 1 - s]:
        s += 1
    ra, rb = a[p : len(a) - s], b[p : len(b) - s]
    same_len = len(ra) == len(rb)
    return {
        "identical": p == n and len(a) == len(b),
        "prefix_bytes": p,
        "suffix_bytes": s,
        "region_a": ra[:window].hex(),
        "region_b": rb[:window].hex(),
        "region_len_a": len(ra),
        "region_len_b": len(rb),
        "same_length": same_len,
        "bits_changed": bit_delta(ra, rb)[:128] if same_len else None,
    }


# --------------------------------------------------------------- provenance


def record(kind: str, fact: str, evidence: dict) -> None:
    """Append one derived fact and the experiment that established it.

    This file is the whole point. A reviewer's first question is "how do you
    know?", and the answer has to be a specific experiment with a specific
    observed delta -- not a citation of somebody else's table.
    """
    DERIVED.mkdir(parents=True, exist_ok=True)
    rec = {"kind": kind, "fact": fact, "evidence": evidence}
    with PROV.open("a") as fh:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")


# ------------------------------------------------------------------ probes


def load_probe(path: Path) -> dict:
    text = path.read_text()
    try:
        import yaml  # optional

        return yaml.safe_load(text)
    except Exception:
        return json.loads(text)


def cmd_probe(args) -> int:
    """Compile a base shader and each variant; diff each against the base."""
    spec = load_probe(Path(args.probe))
    # The base template still contains the placeholder, so it is not valid
    # Metal on its own. It has to be substituted like any other variant --
    # compiling it verbatim fails at the metal stage every time, on every
    # machine, before a single variant is built.
    ref = spec.get("base_substitute")
    if ref is None:
        raise SystemExit(
            f"{args.probe}: spec needs a 'base_substitute' -- the value to put in "
            f"place of '{spec['placeholder']}' to make the reference shader"
        )
    template = spec["base"]
    base_src = template.replace(spec["placeholder"], ref)
    results = []
    with tempfile.TemporaryDirectory() as td:
        wd = Path(td)
        base = compile_shader(base_src, "base", wd, args.arch)
        if not base.ok:
            print(f"  BASE FAILED ({spec['placeholder']} -> {ref!r}): {base.error}")
            return 2
        print(f"  base [{spec['placeholder']} -> {ref}]: {len(base.text)} bytes native")
        for v in spec["variants"]:
            # Substitute from the ORIGINAL template. base_src has already had
            # the placeholder replaced, so substituting from it is a no-op and
            # every variant compiles byte-identical to the base -- which reports
            # IDENTICAL for everything and looks like a real measurement.
            src = template.replace(spec["placeholder"], v["substitute"])
            b = compile_shader(src, v["name"], wd, args.arch)
            if not b.ok:
                print(f"  {v['name']:<28} FAILED  {b.error[:80]}")
                continue
            d = align_and_diff(base.text, b.text)
            results.append({"variant": v["name"], "substitute": v["substitute"], **d})
            bits = d["bits_changed"]
            desc = (
                "identical"
                if d["identical"]
                else f"{len(bits)} bit(s) {bits}"
                if bits is not None
                else f"length {d['region_len_a']}->{d['region_len_b']}"
            )
            print(f"  {v['name']:<28} {desc}")
    record(
        "probe",
        spec.get("claim", spec.get("name", args.probe)),
        {"probe": str(args.probe), "results": results},
    )
    print(f"\n  recorded to {PROV.relative_to(REPO)}")
    return 0


def cmd_report(args) -> int:
    if not PROV.exists():
        print("  no provenance yet")
        return 1
    recs = [json.loads(line) for line in PROV.read_text().splitlines() if line.strip()]
    print(f"  {len(recs)} derived fact(s)\n")
    for r in recs:
        print(f"  [{r['kind']}] {r['fact']}")
        for res in r["evidence"].get("results", [])[:4]:
            b = res.get("bits_changed")
            # An identical result has bits_changed == [], which is falsy, so a
            # truthiness test rendered it the same as a length change (None).
            # For fsub_form, "identical" IS the finding -- a+(-b) matching a-b
            # byte for byte is what shows subtraction is not its own opcode --
            # so conflating the two hides the result.
            if res.get("identical"):
                shown = "identical"
            elif b is None:
                shown = f"length {res.get('region_len_a')} -> {res.get('region_len_b')}"
            else:
                shown = f"{len(b)} bit(s) {b}"
            print(f"      {res['variant']:<26} {shown}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--arch", default="applegpu")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("probe", help="run one minimal-pair probe file")
    p.add_argument("probe")
    p.set_defaults(fn=cmd_probe)
    r = sub.add_parser("report", help="summarise the provenance trail")
    r.set_defaults(fn=cmd_report)
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
