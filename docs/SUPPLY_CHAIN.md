# Supply Chain

## Dependencies

| Component | Source | License | How it is obtained |
|-----------|--------|---------|-------------|
| Ghidra | NSA/GitHub | Apache 2.0 | Official release zip, version pinned in the workflows and checked against the SHA-256 published on its release page |
| JDK 21 (JDK 25 for the Ghidra 12.2 release build) | Eclipse Temurin | GPL+CE | `actions/setup-java` |
| Gradle | Gradle Inc. | Apache 2.0 | The runner's preinstalled Gradle; no wrapper is committed |

## No Runtime Dependencies
This extension has zero runtime dependencies beyond Ghidra itself.

## Build
CI builds on GitHub Actions against a pinned Ghidra version. Every action,
including the `actions/*` ones, is pinned by commit SHA, with the release tag
in a comment. Byte-for-byte reproducibility of the extension zip has not been
verified.

The release workflow compiles every `.slaspec` before packaging and fails if a
language in `applegpu.ldefs` has no compiled `.sla`.

## Release artifacts
Each release carries two extension zips, one built against Ghidra 12.1.3 and
one against Ghidra 12.2, a CycloneDX SBOM for each
(`sbom-ghidra-<version>.json`, from `scripts/generate_sbom.py`), and a
`SHA256SUMS` file covering all of them. The
workflow requests a build-provenance attestation on a best-effort basis; the
release notes, published from `docs/release-notes/<tag>.md`, state whether one
was produced. Releases are not signed. Each SBOM lists the Mesa-derived G15
grammar (`applegpu_agx2.sinc`, MIT) as a component of the zip.

## ISA Reference Provenance
- `dougallj/applegpu`: BSD-3-Clause, GitHub-hosted
- Mesa Asahi compiler: MIT, freedesktop.org GitLab
- Both are widely reviewed open-source projects
