# Supply Chain

## Dependencies

| Component | Source | License | How it is obtained |
|-----------|--------|---------|-------------|
| Ghidra | NSA/GitHub | Apache 2.0 | Official release zip, version pinned in the workflows |
| JDK 21 | Eclipse Temurin | GPL+CE | `actions/setup-java` |
| Gradle | Gradle Inc. | Apache 2.0 | The runner's preinstalled Gradle; no wrapper is committed |

## No Runtime Dependencies
This extension has zero runtime dependencies beyond Ghidra itself.

## Build
CI builds on GitHub Actions against a pinned Ghidra version. Third-party
actions are referenced by release tag, not by commit SHA. Byte-for-byte
reproducibility of the extension zip has not been verified.

The release workflow compiles every `.slaspec` before packaging and fails if a
language in `applegpu.ldefs` has no compiled `.sla`.

## Release artifacts
Each release carries the extension zip, a CycloneDX `sbom.json`
(`scripts/generate_sbom.py`), and a `SHA256SUMS` file covering both. The
workflow requests a build-provenance attestation on a best-effort basis; the
release body states whether one was produced. Releases are not signed.

## ISA Reference Provenance
- `dougallj/applegpu`: BSD-3-Clause, GitHub-hosted
- Mesa Asahi compiler: MIT, freedesktop.org GitLab
- Both are widely reviewed open-source projects
