# Supply Chain

## Dependencies

| Component | Source | License | Verification |
|-----------|--------|---------|-------------|
| Ghidra | NSA/GitHub | Apache 2.0 | Official releases only |
| JDK 17 | Eclipse Temurin | GPL+CE | Official releases only |
| Gradle | Gradle Inc. | Apache 2.0 | Wrapper checksums |

## No Runtime Dependencies
This extension has zero runtime dependencies beyond Ghidra itself.

## Build Reproducibility
Builds are deterministic given the same Ghidra version and JDK.
CI builds on GitHub Actions using pinned versions.

## ISA Reference Provenance
- `dougallj/applegpu`: BSD-3-Clause, GitHub-hosted
- Mesa Asahi compiler: MIT, freedesktop.org GitLab
- Both are widely reviewed open-source projects
