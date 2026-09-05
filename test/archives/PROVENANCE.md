<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Archive fixtures

Metal Binary Archives built on this machine from the `.metal` source beside
each one, by `scripts/generate_binary_archive.swift` on an Apple M4 Max. They
are first-party compiler output, same provenance as `test/kernels/*.bin`.

They are checked in so `tests/test_loader_end_to_end.py` can run **without the
Metal toolchain**. Building an archive needs macOS, Xcode and a real GPU
(`MTLBinaryArchive` will not serialise without one), which is why the loader had
no coverage in CI and why a bug that made the module useless survived a green
test suite. With these, CI needs only Ghidra.

| file | pipelines | what it covers |
|---|---|---|
| `compute_one.bin` | one compute kernel | the base case: descend into the nested Mach-O and disassemble |
| `compute_three.bin` | three compute kernels | several nested objects in one outer section, padded apart |
| `render_vf.bin` | one vertex + one fragment | `__TEXT,__vertex` and `__TEXT,__fragment`, which compute archives never produce |

Rebuild with:

```bash
xcrun -sdk macosx metal -c compute_one.metal -o /tmp/s.air
xcrun -sdk macosx metallib /tmp/s.air -o /tmp/s.metallib
swift ../../scripts/generate_binary_archive.swift /tmp/s.metallib compute_one.bin
```

The bytes are not expected to be reproducible across toolchain versions; these
are fixtures for the loader, not for the decoder, and the assertions on them are
structural (does it descend, how many blocks, is the first instruction real)
rather than exact.
