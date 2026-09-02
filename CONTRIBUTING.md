<!-- Copyright 2026 Christopher Wright; SPDX-License-Identifier: AGPL-3.0-or-later -->
# Contributing

Contributions are welcome — bug reports, new instruction encodings, corrected
bit-fields, test corpora, documentation.

Please read the licensing section below before you open a pull request. It
asks for something slightly broader than a plain "inbound = outbound" policy,
and it is easier to agree to it up front than to chase sign-off afterwards.

## Licensing of contributions

This project is **AGPL-3.0-or-later**, and is additionally offered under
separate commercial terms to users who cannot comply with the AGPL. That dual
arrangement only works while one party can license the whole work, so
contributions carry two things:

1. **Your contribution is licensed to the public under AGPL-3.0-or-later**,
   the same licence as the rest of the project.

2. **You also grant Christopher Wright** (the copyright holder) a perpetual,
   worldwide, non-exclusive, royalty-free, irrevocable licence to use,
   reproduce, modify, prepare derivative works of, publicly display, sublicense
   and distribute your contribution **under any licence terms, including
   proprietary ones**.

Point 2 is what lets commercial licences continue to be offered for the
project as a whole. It does **not** take your copyright away — you keep it,
and you remain free to use your own contribution however you like, including
in your own proprietary work. It only means your contribution can travel with
the rest of the project under a commercial licence.

If you are contributing on behalf of an employer, make sure you have the
authority to grant the above. If you cannot grant point 2, say so in the pull
request — a contribution can still be accepted under AGPL alone, but it will
be tracked so that commercially licensed builds can exclude it.

## Sign your commits (DCO)

Every commit must carry a `Signed-off-by` line certifying the Developer
Certificate of Origin 1.1 (reproduced below). Add it automatically with:

    git commit -s

which appends:

    Signed-off-by: Your Name <your.email@example.com>

Use your real name and a real email address.

### Developer Certificate of Origin 1.1

By making a contribution to this project, I certify that:

    (a) The contribution was created in whole or in part by me and I have the
        right to submit it under the open source licence indicated in the file; or

    (b) The contribution is based upon previous work that, to the best of my
        knowledge, is covered under an appropriate open source licence and I
        have the right under that licence to submit that work with
        modifications, whether created in whole or in part by me, under the
        same open source licence (unless I am permitted to submit under a
        different licence), as indicated in the file; or

    (c) The contribution was provided directly to me by some other person who
        certified (a), (b) or (c) and I have not modified it.

    (d) I understand and agree that this project and the contribution are
        public and that a record of the contribution (including all personal
        information I submit with it, including my sign-off) is maintained
        indefinitely and may be redistributed consistent with this project or
        the open source licence(s) involved.

## Where instruction encodings came from

This is a reverse-engineering project, so provenance matters more here than in
most codebases. When you add or correct an encoding, say in the pull request
how you established it. For example:

- observed in vendor-toolchain output (give the compiler and flags, and add a
  test case to the corpus where possible);
- derived from vendor documentation (cite it);
- taken from another reverse-engineering project (**name it and give its
  licence** — code or tables lifted from a differently-licensed project may
  need an attribution notice, and in some cases cannot be accepted at all);
- inferred or guessed (say so plainly — speculative encodings are acceptable
  in modules marked UNVALIDATED, but they must be labelled).

Do not paste material from vendor SDK headers, leaked documentation, or
decompiled proprietary tools.

### Changes under `tools/derive/`

That harness has its own method: each field is established by minimal-pair
differential compilation or load correlation, with the evidence recorded. If
you cannot establish a field that way, leave it undecoded and say so. Say which
references you have read, and when.

State the evidence class for each claim, strongest first:

1. **single-instruction body** — the body between the loads and the store is
   one instruction, so its length is its byte count;
2. **stalled tail** — decoding stalls with a one-instruction remainder,
   checked against the store;
3. **whole-stream dataflow consistency** — the stream tiles exactly, something
   wrote the register the store reads, and every intermediate result is
   consumed;
4. **tiling alone** — establishes nothing on its own, and is not sufficient
   evidence for a table entry.

Two things a change must not do. It must not raise the coverage figure while
lowering operand validity — adding any plausible source makes an otherwise
unread destination look read, so coverage improves whether or not the claim is
true. And it must not overwrite an entry that has direct single-instruction
evidence behind it; `python3 tools/derive/audit.py` fails the build on that,
and it exists because it has happened twice.

## Practical checks

Before opening a pull request:

- every `.slaspec` in `data/languages/` still compiles:
  `$GHIDRA_INSTALL_DIR/support/sleigh -e <file>.slaspec`
- the repository's CI checks pass (formatting, build, and any decode tests);
- new encodings come with a test case where a corpus exists;
- for `tools/derive/` changes: `python3 tools/derive/audit.py` reports zero
  contradictions, `python3 tools/derive/coverage.py` has not regressed, and
  `pytest tests/` passes (the end-to-end tests skip without a Metal toolchain
  and a real GPU, so run them on macOS before opening the request).
