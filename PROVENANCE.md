<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Provenance

This file records where the instruction encodings in this module came from.
For a reverse-engineering project that matters more than it does in most
codebases, both for licence hygiene and so that anyone correcting an encoding
knows what the original claim rested on.

## How the encodings were derived

**Apple AGX.** Encodings were
established by Metal toolchain output; G13 partial, later generations stubbed.

## References consulted

The projects and documents below are listed for the reader's benefit and to acknowledge the work.

- [dougallj/applegpu](https://github.com/dougallj/applegpu) — BSD-3-Clause
- [Mesa Asahi compiler](https://gitlab.freedesktop.org/mesa/mesa/-/tree/main/src/asahi/compiler)
- [Apple GPU ISA docs](https://dougallj.github.io/applegpu/docs.html)
- [Alyssa Rosenzweig's blog](https://rosenzweig.io/)

## Licence interaction

This module is AGPL-3.0-or-later; see LICENSE.

## Validation status

This module is **not** fully validated against a reference disassembler.
Encodings marked UNVALIDATED in the README and in `docs/opcodes.csv` are
best-effort interpretations and should be treated as such.

## Contributing

Anyone adding or correcting an encoding must say how they established it —
see CONTRIBUTING.md. Contributions derived from differently-licensed projects
may require an attribution notice, and in some cases cannot be accepted.
