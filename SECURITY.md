# Security Policy

## Reporting Vulnerabilities

If you discover a security vulnerability in this project, please report it
responsibly by opening a GitHub issue or contacting the maintainers directly.

## Scope

This is a reverse engineering tool for analyzing GPU shader binaries.
It processes untrusted binary input (Metal Binary Archives, Mach-O files,
raw GPU code). The primary attack surface is the loader's binary parsing logic.

## Mitigations

- The loader validates magic numbers before parsing
- Binary size limits prevent resource exhaustion
- Mach-O parsing bounds-checks section offsets
- No network access or code execution from analyzed binaries
