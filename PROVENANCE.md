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

## The derivation harness

`tools/derive/` holds a second line of work. Encodings there are derived by
minimal-pair differential compilation — compile two shaders differing in one
semantic element, diff the native instruction stream.

Its provenance discipline is recorded in `tools/derive/README.md`: what each
claim rests on, which rules were rejected *after* they improved the headline
figure, and which entries rest on evidence thin enough to be flagged in the
source. Two currently are.

The derivation was carried out on macOS against a real M4 Max GPU, and its
measurements are reproducible from the harness in this repository.

## Validation status

Apple publishes no GPU disassembler, so this module cannot be checked against
the vendor at all. What it has been checked against, and how far that goes, is
recorded in full in [`docs/VALIDATION.md`](docs/VALIDATION.md): the short form
is 18.8% exact operand-level agreement for G13 against the two community
models of the ISA, and no validation whatsoever for G15/G16, whose encoding is
not publicly modelled.

Separately, and not to be conflated with that figure: the derivation harness
frames all 13 genuine Apple M4 binaries end to end, 4110/4110 bytes, and
534/534 of its own shader corpus (`docs/VALIDATION.md` §3.4). Only 11 of the 13
additionally pass the dataflow check, which is stated beside the headline
rather than below it.
That is internal consistency against the compiler's own output, not agreement
with a reference, and it coexists with 152 of 501 instructions (30%) on
the real binaries rendering as a placeholder form rather than a named
operation.

Constructors that were opcode assignments chosen by hand rather than derived
from an encoding have been withdrawn rather than left in place behind an
UNVALIDATED label; `docs/VALIDATION.md` §4 lists each one and the evidence
against it. A guess in a decoder is invisible to whoever reads its output,
which is why the bar here is evidence rather than plausibility.

## Contributing

Anyone adding or correcting an encoding must say how they established it —
see CONTRIBUTING.md. Contributions derived from differently-licensed projects
may require an attribution notice, and in some cases cannot be accepted.
