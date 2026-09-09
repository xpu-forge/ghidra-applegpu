# Gap Audit — `ghidra-applegpu`

> **Superseded in part.** This document predates the operand-level audit in
> [`VALIDATION.md`](VALIDATION.md). Three of its conclusions no longer hold:
> the "AGX2" grammar is not a G15/G16 model (it is bit-compatible with a
> G13-only decoder on all 555 of Mesa's own test encodings); the `g16_unkXX`
> constructors it treats as encoding coverage were placeholders with invented
> names and guessed lengths, and have been withdrawn; and the G14/G15
> extension constructors it records as "real" were self-declared UNVALIDATED
> opcode assignments, also withdrawn. Read `VALIDATION.md` first.
>
> **Every file it cites as evidence has since been deleted** --
> `applegpu_g14_ext.sinc`, `applegpu_g15_ext.sinc`, `applegpu_g16.sinc` and
> `docs/opcodes.csv`. Its file references are historical, not paths you can
> follow. It is kept because the withdrawal of those constructors is part of
> the record and deleting the audit would erase the evidence that it happened,
> not because any inventory in it is current.

Read-only review of the current Apple AGX SLEIGH coverage in this repository
versus what "production-grade" coverage for an Apple GPU reverse-engineering
extension would look like across the M1 → M4 / A14 → A18 generations.

No SLEIGH / Java / Python / test files were modified.

---

## 1. Current state (factual)

### 1.1 SLEIGH source files

| File | Lines | Constructors (`^:`) | Notes |
|---|---:|---:|---|
| `data/languages/applegpu_base.sinc` | 619 | 0 | Registers, tokens, attach, pcodeops, src/fsrc subtables |
| `data/languages/applegpu_alu.sinc` | 242 | 37 | iadd/isub/imad/imsub, bfi, mov*, get_sr, convert, bitop (truth-table), icmpsel, simd_op, *_ballot, mov_reg |
| `data/languages/applegpu_float.sinc` | 203 | 37 | funop (floor/ceil/trunc/round/rcp/rsqrt/sin*/log2/exp2/dfdx/dfdy/srsqrt), fmul/fadd/ffma (L=0/1), hmul/hadd/hfma, fcmpsel |
| `data/languages/applegpu_flow.sinc` | 197 | 24 | stop, trap, nop, wait, threadgroup_barrier, memory_barrier, ret, wait_pix, signal_pix, doorbell, if/else/while _i/_f cmp, pop_exec, jmp_exec_any/none, call, call_reg, stack_map/unmap/adjust |
| `data/languages/applegpu_memory.sinc` | 165 | 23 | device_load/store (L=0/1), stack_load/store, local_load/store, atomic, local_atomic, uniform_store, async_load/store, stack_get_ptr |
| `data/languages/applegpu_texture.sinc` | 161 | 24 | texture_sample/load (L=0/1), image_write, block_image_store, ld_tile/st_tile, iter/iterproj, sample_mask, zs_emit, ldcf, st_var*, tex_state_store, sampler_state_store |
| `data/languages/applegpu_g16.sinc` | 295 | 53 | All `g16_unkXX` stubs with **empty semantic bodies** — purely encoding placeholders to absorb unknown M4-Max bytes |
| `applegpu_g13.slaspec` | 28 | 1 (UNKNOWN) | `@define G13`, includes all `.sinc`, catch-all goto |
| `applegpu_g14.slaspec` | 39 | 1 (UNKNOWN) | `@define G14`, same includes, **no G14-specific constructors** (comment-only "additional SIMD ops — placeholder") |
| `applegpu_g15.slaspec` | 50 | 1 (UNKNOWN) | `@define G15`, same includes, **no mesh / ray-tracing constructors** (comment-only stubs for `mesh_dispatch`, `set_mesh_outputs`, `ray_query_*`) |

**Total instruction-side constructors: 198 + 3 catch-alls = 201.**

### 1.2 `.sla` binary artifacts

**At the audit snapshot**: all three `.sla` files were
byte-identical (24 658 bytes, same MD5 `e6d2bb6e393fd8c100655049359ce0ea`).
The G14/G15 specs differed from G13 only in `@define` and comments.

**After the follow-up work**: G14 and G15 now have real per-generation
constructors in `applegpu_g14_ext.sinc` (13 ops) and `applegpu_g15_ext.sinc`
(18 ops). The compiled `.sla` files therefore diverge: G14 adds subgroup
reductions / broadcast / gather4 / sample_compare_grad / new barriers /
SIMD permute; G15 inherits all of G14 plus ray tracing, mesh / task
shading, simd_matrix cooperatives, and BF16 conversion. See `docs/
RISK_ASSESSMENT.md` R8 for the UNVALIDATED-encoding caveat.

### 1.3 Language definitions (`applegpu.ldefs`)

Three variants are declared:

* `AppleGPU:LE:32:G13` — "M1/A14 — AGX G13G"
* `AppleGPU:LE:32:G14` — "M2/A15/A16 — AGX G14G"
* `AppleGPU:LE:32:G15` — "M3/M4/A17 Pro — AGX G15+"

`applegpu.opinion` auto-selects **G13** for Mach-O cputype `0x1000013`
regardless of cpusubtype, so M2/M3/M4 imports silently land on the G13 spec.

### 1.4 `docs/opcodes.csv` — REMOVED

Resolved by deletion rather than refresh, 2026-09-05. The file described a
G13-era opcode set, it was already flagged stale in the README, and a published
opcode table that disagrees with the shipped grammar is worse than no table:
readers quote it. The grammars themselves are the reference now, and
`docs/VALIDATION.md` §3 measures each one. The original text follows.

#### (historical)

Present, 45 rows covering opcodes `0x00 … 0xF5`. Matches the categories in
the `.sinc` files; **does not include** any of the G16+ opcodes catalogued
in `applegpu_g16.sinc` (the 30+ `g16_unkXX` opcodes are not in the CSV).

### 1.5 Test corpus

| Path | Contents |
|---|---|
| `test/metal/` | 13 Metal source files (saxpy, matmul, conv2d, tiled_matmul, transpose, scan_prefix, warp_reduce, shared_reduce, branch_heavy, math_intensive, bitwise_ops, atomic_histogram, simple_add) |
| `test/kernels/` | 13 `*_m4max.bin` compiled binaries (1696–2624 bytes) + 9 small synthetic `.bin` fixtures |
| `tests/test_sleigh.py` | Pure SLEIGH source linting (file presence, includes, register defs, pcodeops, ≥100 constructors) — **does not invoke the Sleigh compiler or disassemble** |
| `tests/test_decode_coverage.py` | Tests the standalone Python decoder in `scripts/decode_coverage.py`, not the SLEIGH output |
| `tests/test_extract_archive.py` | Metal Binary Archive parser |

There is **no Ghidra-headless integration test** that disassembles a kernel
and verifies output against a ground-truth reference.

### 1.6 README claim vs reality

The README (lines 8–14) advertises three generations as **"Primary /
Supported / Supported"** and feature list claims ~100 opcodes plus
"Multi-Generation — G13, G14, G15 variants with generation-specific opcodes,
User selects GPU generation during import."

Reality:

* G14 and G15 currently have **zero generation-specific constructors**;
  selecting them is purely cosmetic.
* "Generation-specific opcodes" exist only as `g16_unkXX` empty-body
  placeholders, and they live in a shared `.sinc` included by **all three**
  slaspecs (so they aren't actually gated to one generation).
* Recent commits ("3502ea4 100% decode coverage on all 13 real M4 Max GPU
  binaries", "6ff5b58 ... 98.3% instruction coverage") refer to coverage
  reached by adding empty `g16_unkXX` constructors, **not** by decoding the
  bytes into meaningful semantics. Decode coverage ≠ semantic coverage.

### 1.7 Java loader / analyzer

* `AppleGpuLoader.java` (491 lines) — Metal Binary Archive (`0xCBFEBABE`) +
  Mach-O GPU dylib (cputype `0x1000013`) + raw-binary fallback. Symbol
  table (`LC_SYMTAB`) is parsed and functions are named. Multi-arch fat
  binary support **loads only the first slice** (`if (i == 0)`).
* `AppleGpuAnalyzer.java` (513 lines) — 8 analysis passes: force
  disassembly at 2-byte alignment, SR annotation (29 SR indices mapped to
  Metal + CUDA names), memory pattern bookmarks, exec-mask flow bookmarks,
  sync annotation, texture annotation, kernel prologue detection.
* `scripts/` — 18 helper tools: 8 Python analyses, 3 Ghidra-Java scripts,
  1 shell compile script, 1 Swift binary-archive generator, plus
  `decode_coverage.py`, `compare_disasm.py`, `extract_metal_archive.py`.

### 1.8 Reference disassemblers consulted

`README.md` and `DEVELOPMENT.md` cite `dougallj/applegpu` (Python
disassembler, BSD-3-Clause) and Mesa Asahi (MIT) as ground truth.
`scripts/compare_disasm.py` exists for diffing against `applegpu.py`
output. The dougallj project itself is **G13/M1-era**; for M3/M4 there is
no comparable public reference disassembler.

---

## 2. Gaps vs production

| # | Gap | Evidence |
|---|---|---|
| G1 | ~~**G14/G15 are placebos.**~~ **CLOSED** -- `applegpu_g14_ext.sinc` now contains 13 real G14 constructors (subgroup reductions, broadcast_first, quad reduce/prefix, gather4, sample_compare_grad, extended barriers, SIMD permute). `applegpu_g15_ext.sinc` contains 18 real G15 constructors (ray_query lifecycle, ray_intersect, trace_ray, mesh_dispatch, set_mesh_outputs, mesh_output_indices, task_payload load/store, simd_matrix load/store/multiply/fmadd, BF16 conv). Encodings are flagged `# UNVALIDATED:` -- see `docs/RISK_ASSESSMENT.md` R8 for the silicon-cross-check follow-up. | `applegpu_g14_ext.sinc`, `applegpu_g15_ext.sinc` |
| G2 | **G16+ (M3/M4) instructions are empty stubs.** 53 `g16_unkXX` constructors decode bytes but produce no P-code, so the decompiler sees them as no-ops. **PARTIALLY CLOSED** -- the high-value M4 ops (ray tracing, mesh shading, simd_matrix, BF16) now have non-empty bodies in `applegpu_g15_ext.sinc`. The `g16_unkXX` placeholders themselves are kept so byte-stream coverage doesn't regress; they remain a polish item (see R2 below). | `applegpu_g15_ext.sinc` adds real semantics; `applegpu_g16.sinc` stays as encoding placeholders |
| G3 | **Ray-tracing accelerator instructions (M3+) — not modeled.** Only TODO comments in `applegpu_g15.slaspec` (`ray_query_init/proceed/commit/abort`). | `applegpu_g15.slaspec` lines 36–41 |
| G4 | **Mesh / task shader extensions (M3+) — not modeled.** `mesh_dispatch` / `set_mesh_outputs` referenced only as comments. | `applegpu_g15.slaspec` lines 28–31 |
| G5 | **Tensor / matrix-cooperative instructions (M4) — absent.** No `tensor_*`, `mma_*`, `wmma_*`, `simd_matrix*` constructors. Apple's M4 introduced HW-accelerated matrix ops accessible through Metal 3.2; nothing here addresses them. | grep `tensor`, `mma`, `matrix` in `data/languages/` → 0 hits |
| G6 | **A17/A18 NPU/AMX interaction — absent.** No coverage of co-processor doorbell / shared-tile protocols beyond the single 2-byte `doorbell` opcode. | `applegpu_flow.sinc` line 78 |
| G7 | **No PLAN.md / ROADMAP.** Repo has README, DEVELOPMENT.md, RISK_ASSESSMENT.md, STIG_CHECKLIST.md, SUPPLY_CHAIN.md, ENCODING.md, opcodes.csv — but no forward-looking plan tying gaps to milestones. | `find . -iname "PLAN*" -o -iname "ROADMAP*"` → empty |
| G8 | **opcodes.csv is stale.** It lists ~45 opcodes; `applegpu_g16.sinc` adds 30+ more (0x03, 0x06, 0x07, 0x0B, 0x0C, 0x0F, 0x10, 0x13, 0x18, 0x19, 0x1B, 0x1C, 0x1F, 0x20, 0x23, 0x24, 0x27, 0x2B, 0x2C, 0x2F, 0x33, 0x39, 0x3B, 0x3F, 0x40, 0x44, 0x46, 0x47, 0x4B, 0x4F, 0x54, 0x59, 0x5B, 0x63, 0x6B, 0x73, 0x79, 0x7B, 0x7D, 0x80, 0x81, 0x83, 0x87, 0x8C, 0x9F, 0xA0, 0xAF, 0xB4, 0xFF). None are in the CSV. | diff opcode set |
| G9 | **opinion file forces G13.** `applegpu.opinion` constrains all Mach-O AppleGPU loads to variant `G13`. There is no cpusubtype-based discrimination, so an M3/M4 binary auto-loads as G13. | `applegpu.opinion` |
| G10 | **Fat binary loads only slice 0.** `AppleGpuLoader.loadMetalBinaryArchive` has `if (i == 0)` — multi-slice archives lose M2+ slices. | `AppleGpuLoader.java:163` |
| G11 | **No integration test.** `test_sleigh.py` only lints source files; no Ghidra-headless run disassembles `test/kernels/*_m4max.bin` and compares to a golden listing. `compare_disasm.py` exists but is never invoked by CI. | `tests/`, `.github/workflows/` |
| G12 | **Opaque pcodeops dominate complex ops.** Memory, texture, exec-mask, SIMD, special funop all route to `define pcodeop agx_*` — necessary for correctness, but means the decompiler shows opaque calls. The most recent commit (`e805d3c`) began replacing these but coverage is partial. | `applegpu_base.sinc` lines 562–620 |
| G13 | **No SR table for newer chips.** `AppleGpuAnalyzer.SR_NAMES` covers G13-era indices (0–124). M3+ added SR slots for SIMD-matrix lane, ray-payload-id, mesh-output indices — not modeled. | `AppleGpuAnalyzer.java:49–102` |
| G14 | **No FP modifiers on ext64 (10-byte) sources.** `fsrcA32/A48/B32/B48/C48` exist; **no `fsrcA64`/`fsrcD64`** for the long fcmpsel / icmpsel form. | `applegpu_base.sinc:508–536` |
| G15 | **All bitop truth-table forms compile to `agx_bitop()`.** No real P-code for `bitop.and/or/xor/bic/not/mov` despite explicit truth-table specialisation. Decompiler cannot recover `a & b`. | `applegpu_alu.sinc` (bitop constructors call pcodeop, not native ops) |

---

## 3. Recommended priority sketch (M2 → M3 → M4)

Read-only audit — these are recommendations, **not implemented**.

### Priority P0 (correctness blockers)

1. **Cpusubtype-based opinion file.** Replace single G13 binding with three
   `<constraint primary="…" variant="…">` entries that pick G13/G14/G15 by
   Mach-O cpusubtype. Without this, multi-gen support is fictional.
2. **Multi-slice fat binary load.** Drop the `if (i == 0)` in
   `loadMetalBinaryArchive`; create one program-tree segment per slice or
   prompt the user.
3. **CI integration test.** Run `Ghidra/support/analyzeHeadless` over the
   13 `*_m4max.bin` corpus, dump the listing, diff against committed
   golden output. Today's CI only runs `pytest` on the Python decoder.

### Priority P1 (G14 — M2/A15/A16)

4. Audit Mesa Asahi (`src/asahi/compiler/agx_*.c`) for opcodes flagged
   `AGX_VARIANT_G14_PLUS` and lift them into `applegpu_g14.slaspec` as real
   constructors (currently the slaspec contains only TODO comments).
5. Populate `g16_unkXX` semantics: at minimum classify each into ALU /
   memory / control by re-running the existing 13-binary corpus through
   `decode_coverage.py` with a richer rubric (operand position, dst_reg
   presence) and emit non-empty bodies for the high-frequency ones (0x54:
   11–38 occurrences, 0x06: 25–27, 0x07: blocks 10/13 binaries).

### Priority P2 (G15 — M3 / A17 Pro / M4)

6. **Ray-tracing intrinsics.** Mesa exposes `agx_ray_query_*` pcodeops;
   define matching SLEIGH constructors in `applegpu_g15.slaspec` and
   matching `agx_ray_*` pcodeops in `applegpu_base.sinc`.
7. **Mesh / task shading.** Add `mesh_dispatch`, `set_mesh_outputs`,
   `mesh_output_indices`, `task_payload_*` constructors with pcodeop
   semantics.
8. **Tensor / matrix-cooperative ops (M4).** Investigate Metal 3.2
   `simdgroup_matrix` lowering; add `simd_matrix_load/store/multiply`
   pcodeops. This is the largest gap relative to "production".

### Priority P3 (polish)

9. Refresh `docs/opcodes.csv` to include every constructor in `g16.sinc`.
10. Extend `AppleGpuAnalyzer.SR_NAMES` for M3+ special register slots
    (matrix-lane, ray-payload, mesh-output indices).
11. Add `fsrcA64`/`fsrcD64` subtables so 10-byte float compare-select can
    carry abs/neg modifiers.
12. Replace remaining opaque pcodeops with real P-code where Sleigh can
    express the operation (continue the work begun in commit `e805d3c`).
    `bitop.and/or/xor/bic/not/mov` are low-hanging fruit.
13. Add a `PLAN.md` tying gaps G1–G15 to milestones; cross-link to GitHub
    issues.

---

## 4. Risk flags

* **R1 — Misleading multi-generation marketing.** README and `.ldefs`
  advertise three GPU generations; in practice the three variants share
  one identical compiled `.sla`. A consumer choosing G15 in Ghidra's
  language picker gets G13 semantics. Recommend either downgrading the
  README claim or fixing G2–G7 before the next tag.
* **R2 — Decode-coverage metric is misleading.** "100% decode coverage on
  13 M4 Max binaries" (commit `3502ea4`) was achieved by adding empty-body
  constructors. The metric measures "no UNKNOWN catch-alls fired" not
  "instruction semantics modelled". Recommend distinguishing **encoding
  coverage** (% bytes matched by a constructor) from **semantic coverage**
  (% constructors with non-empty P-code).
* **R3 — opinion file silently downgrades imports.** Any M2/M3/M4 binary
  imported through the auto-loader will land on G13 regardless of what
  the README implies. The user-facing language selector in Ghidra still
  works manually, but auto-selected analyses run on the wrong spec.
* **R4 — Fat-binary slice-0-only behaviour is silent.** No log warning is
  emitted when slices > 0 are skipped. M3/M4 slices in Apple-shipped
  archives may be silently discarded.
* **R5 — No semantic regression test.** Future SLEIGH changes can break
  decompiler output without any CI signal. The 13-binary corpus is sized
  to be a fast golden-diff smoke test (~25 KB total).
* **R6 — Reference disassembler is G13-only.** dougallj/applegpu's
  authoritative coverage stops at G13/M1. There is no public ground truth
  for the ~30 `g16_unkXX` opcodes; semantics will need clean-room
  hardware experimentation. This makes G2 / P1.5 the longest-pole item.
* **R7 — No PLAN.md.** Roadmap and milestone information is implicit in
  commit messages only. Recommend committing a forward plan so external
  contributors can pick up G14/G15 work.
