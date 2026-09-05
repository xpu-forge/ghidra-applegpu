<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Security Policy

## Reporting Vulnerabilities

Report privately, through GitHub's **Report a vulnerability** button on the
repository's Security tab (a private security advisory). Please do not open a
public issue for a vulnerability: this module parses untrusted binaries, and a
public issue discloses the input before there is a fix.

## Scope

This is a reverse-engineering tool that parses untrusted binary input — Metal
Binary Archives, Mach-O GPU dylibs and raw shader code. The attack surface is
the loader's parsing of attacker-controlled headers in
`src/main/java/applegpu/AppleGpuLoader.java`.

Ghidra is a memory-safe JVM application, so the realistic impact of a malformed
input is denial of service or a misleading analysis, not memory corruption or
code execution. Nothing in this module executes analysed code or opens a
network connection.

## Mitigations

Each item below was verified against the code and by feeding the loader
crafted inputs; the procedure is at the bottom so the claims can be rechecked
rather than trusted.

- **Magic numbers are validated before parsing.** `findSupportedLoadSpecs`
  matches `0xCBFEBABE` / `0xCAFEBABE` / `0xFEEDFACF` before any structured read.
- **Fat-archive slice counts and extents are bounds-checked.** A slice table
  that cannot fit in the file is rejected outright; an individual slice whose
  offset and size fall outside the file is logged and ignored rather than used
  as a base for later reads.
- **Section headers, file extents and load addresses are bounds-checked.**
  `sectFileOff`, `sectSize` and `sectAddr` all come from the binary. A section
  claiming bytes past the end of the file, or an address outside the processor's
  address space, is logged and skipped; the rest of the file still loads.
- **No network access and no execution of analysed code.**

### What is not mitigated

- **The loader's automated coverage does not run in CI.**
  `tests/test_loader_end_to_end.py` imports a real archive through the loader
  and requires instructions back, but it skips without both the Metal toolchain
  and a Ghidra with the extension installed — neither of which CI has. The
  bounds checks above are covered only by the manual procedure below. A
  loader-only regression would not be caught by a green CI run, and one already
  was not: the loader mapped the wrong Mach-O level for some time while every
  decode figure stayed at 100%, because those figures never touch it.
- **Only the first matching fat slice is loaded.** Additional slices are
  reported in the log and skipped. This is a completeness limitation, not a
  safety one.
- **The symbol-table and load-command paths are less exercised** than the
  section path, which is the one the crafted inputs below cover.

### Rechecking the claims

Needs macOS with the Metal toolchain (to build a real archive), a Ghidra
install with the extension installed, and a scratch directory.

```bash
# 1. Build a genuine Metal Binary Archive to mutate.
python3 - <<'PY'
import sys, subprocess, pathlib
sys.path.insert(0, "tools/derive")
import corpus as C
src = C.kernel("float", "a[idx]*b[idx]+c[idx]", nbuf=4)
d = pathlib.Path("/tmp/archtest"); d.mkdir(exist_ok=True)
(d/"s.metal").write_text(src)
subprocess.run(["xcrun","-sdk","macosx","metal","-c",str(d/"s.metal"),"-o",str(d/"s.air")], check=True)
subprocess.run(["xcrun","-sdk","macosx","metallib",str(d/"s.air"),"-o",str(d/"s.metallib")], check=True)
subprocess.run(["swift","scripts/generate_binary_archive.swift",str(d/"s.metallib"),str(d/"real.bin")], check=True)
PY

# 2. Mutate the fields the loader must not trust: fat slice count, slice
#    offset, section size, section address.
python3 - <<'PY'
import struct
d = bytearray(open("/tmp/archtest/real.bin","rb").read())
i = d.find(b"__compute\0")            # section_64: name[16] seg[16] addr(8) size(8) off(4)
def out(name, buf): open(f"/tmp/archtest/{name}.bin","wb").write(buf)
a = bytearray(d); struct.pack_into(">I", a, 4, 0x7FFFFFFF);        out("evil_nfat", a)
b = bytearray(d); struct.pack_into(">I", b, 16, 0x7F000000);       out("evil_sliceoff", b)
c = bytearray(d); struct.pack_into("<Q", c, i+32, 0x7FFFFFFF00);   out("evil_sectaddr", c)
e = bytearray(d); struct.pack_into("<Q", e, i+40, 0x7F000000);     out("evil_sectsize", e)
PY

# 3. Every one must either import cleanly with the bad element skipped, or be
#    declined. None may throw, hang, or exhaust memory.
for f in real evil_nfat evil_sliceoff evil_sectaddr evil_sectsize; do
  rm -rf /tmp/sp && mkdir /tmp/sp
  "$GHIDRA_INSTALL_DIR/support/analyzeHeadless" /tmp/sp T \
      -import /tmp/archtest/$f.bin -noanalysis 2>&1 \
    | grep -iE "skipped|ignored|implausible|Exception|OutOfMemory|REPORT"
done
```

`real.bin` must still map `__TEXT,__compute` as CODE — an over-strict check that
rejects valid input is also a failure.
