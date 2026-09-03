#!/usr/bin/env python3
"""Do the grammar's mnemonics say what the decoder says?

`grammar_agreement.py` measures WHERE the grammar puts instruction boundaries.
This measures what it CALLS them, which drifted apart once before: the
generator carried operation names of its own, `agx_decode.py` renamed the
class-2 family to `csel.*` / `cmp.*` / `cond_combine`, and a Ghidra user went on
reading `minmax` for bytes `tools/derive` had stopped calling that. Nothing
failed, because nothing compared the two.

`scripts/gen_agx_derived_sleigh.py` now takes every mnemonic from
`Insn.mnemonic`, and `stem()` below is the single definition of how a mnemonic
is reduced to something a SLEIGH constructor can carry -- the generator imports
it from here rather than restating it, so the grammar and this check cannot
disagree about the rule itself.

WHAT AGREEMENT MEANS HERE, AND WHY IT IS NOT EQUALITY. `Insn.mnemonic` names
one encoding; a constructor claims a whole rectangle of them, and where several
names fall inside one rectangle the generator emits a name true of all of them
rather than picking a member. So the test is not "same string": it is `covers`,
below -- the grammar's name must be the decoder's, or an honest generalisation
of it, and never a different or a more specific claim. Both directions matter.
A grammar that answers `fmin` where the decoder says `fmax` fails; so does one
that answers `csel.flt` where the decoder will only say `csel`.

The exact-match COUNT is pinned separately by the tests, so generality cannot
creep upward unnoticed while every individual answer stays technically true.

CIRCULARITY, stated plainly: the grammar is generated from the decoder, so this
cannot fail for a good reason on a freshly regenerated tree. What it catches is
the tree that is NOT freshly regenerated -- a decoder edit with a stale .sinc
beside it, which is exactly the drift that happened -- and a generator that
loses a name on the way out.
"""

import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import agx_decode as D  # noqa: E402

# `b3_0_7=0x54` -- byte 3, bits 0..7, value 0x54.
_FIELD = re.compile(r"^b(\d+)_(\d+)_(\d+)=0x([0-9a-fA-F]+)$")
_BR_B2 = re.compile(r"^br_b2=0x([0-9a-fA-F]+)$")
_PAYLOAD_BYTE = re.compile(r"\bb(\d+)=")


def stem(mnemonic, kind):
    """`Insn.mnemonic` reduced to what a SLEIGH constructor may carry.

    Cut at the first space -- what follows is operand text, which SLEIGH
    renders itself out of the fields -- and at the first `?` -- what follows is
    the raw bytes the decoder could not read, which are encoding rather than an
    operation and would put byte values in the grammar's mnemonics. A form the
    decoder declines to name at all becomes its class label with a `?`; that
    label is `agx_decode`'s word for the class, not one invented here.
    """
    if mnemonic is None:
        return f"{kind}?" if kind else "?"
    mnemonic = mnemonic.split(" ", 1)[0]
    q = mnemonic.find("?")
    return mnemonic[: q + 1] if q >= 0 else mnemonic


def payload_bytes(mnemonic):
    """Byte indices a placeholder mnemonic names, e.g. `math?b1=..,b6=..`."""
    if not mnemonic:
        return frozenset()
    q = mnemonic.find("?")
    if q < 0:
        return frozenset()
    return frozenset(int(x) for x in _PAYLOAD_BYTE.findall(mnemonic[q:]))


def covers(grammar, decoder_stem, kind):
    """Is the grammar's mnemonic true of an encoding the decoder calls this?

    Four ways, and nothing else:

      identical                     the ordinary case;
      `csel` for `csel.flt`         a prefix cut at a `.`, so the constructor
                                    names the family and not one member;
      `barrier?` for `barrier.tg`   the decoder's own marked-unknown form of
                                    the same family -- the rectangle spans
                                    forms the decoder does and does not name;
      `math?` for `exp2`            the class label with a `?`, where nothing
                                    finer is true of the whole rectangle.
    """
    if grammar == decoder_stem:
        return True
    if decoder_stem.startswith(grammar + "."):
        return True
    if grammar.endswith("?") and decoder_stem.startswith(grammar[:-1]):
        return True
    return bool(kind) and grammar == f"{kind}?"


def constructors(sinc_path):
    """[(mask, val, nbytes, mnemonic)] for every constructor in a .sinc.

    Reads the file the repository ships rather than re-running the generator,
    so a checked-in .sinc that no longer matches the decoder is caught.
    """
    out = []
    for line in Path(sinc_path).read_text().splitlines():
        if not line.startswith(":"):
            continue
        disp, rest = line[1:].split(" is ", 1)
        pattern = rest.rsplit("{", 1)[0].strip()
        mnemonic = disp.split()[0]
        groups = [g.strip() for g in pattern.split(";")]
        mask = val = 0
        for g in groups:
            for term in g.split("&"):
                term = term.strip()
                m = _FIELD.match(term) or _BR_B2.match(term)
                if not m:
                    continue
                if m.re is _BR_B2:
                    byte, lo, hi, v = 2, 0, 7, int(m[1], 16)
                else:
                    byte, lo, hi, v = int(m[1]), int(m[2]), int(m[3]), int(m[4], 16)
                fm = ((1 << (hi - lo + 1)) - 1) << (byte * 8 + lo)
                mask |= fm
                val |= (v << (byte * 8 + lo)) & fm
        # One 16-bit token per group, except the branch, which is retokenised
        # 2 + 1 + 6 + 1 to carry its unaligned displacement field.
        n = 10 if "brdest" in pattern else 2 * len(groups)
        out.append((mask, val, n, mnemonic))
    return out


def by_length(ctors):
    out = defaultdict(list)
    for c in ctors:
        out[c[2]].append(c)
    return out


def matches(index, raw):
    """The constructors that claim `raw` at its own length."""
    v = int.from_bytes(bytes(raw).ljust(16, b"\x00"), "little")
    return [c for c in index.get(len(raw), ()) if (v ^ c[1]) & c[0] == 0]


def check(index, insns):
    """Compare the grammar's names with the decoder's over a stream of Insn.

    Returns a summary dict; `wrong` is the only entry that is a failure.  A
    `general` entry is a constructor that spans more than one operation and
    says so, and `unclaimed` is a framing gap rather than a naming one.
    """
    s = {
        "total": 0,
        "exact": 0,
        "general": Counter(),
        "wrong": Counter(),
        "unclaimed": Counter(),
    }
    for ins in insns:
        if ins.kind == "preamble":
            continue
        s["total"] += 1
        want = stem(ins.mnemonic, ins.kind)
        hits = matches(index, ins.raw)
        if not hits:
            s["unclaimed"][f"{ins.kind}/{len(ins.raw)}"] += 1
            continue
        got = {c[3] for c in hits}
        if got == {want}:
            s["exact"] += 1
        elif all(covers(g, want, ins.kind) for g in got):
            s["general"][(want, tuple(sorted(got)))] += 1
        else:
            s["wrong"][(want, tuple(sorted(got)))] += 1
    return s


def kernel_insns(kernels_dir):
    """Every instruction the derived decoder frames in the real M4 binaries."""
    import realcov

    for f in sorted(Path(kernels_dir).glob("*_m4max.bin")):
        text = realcov.text_section(f)
        if text is None:
            continue
        yield from D.decode(text)


def corpus_insns(workdir):
    """Every instruction the decoder frames in the compiled shader corpus.

    Raises whatever `shaderbuild` raises when there is neither a build cache
    nor a Metal toolchain; the test that calls it turns that into a skip.
    """
    import corpus
    from shaderbuild import BuildError, build

    for ty, label, expr, nbuf in corpus.all_shaders():
        try:
            text = build(corpus.kernel(ty, expr, nbuf), f"{ty}_{label}", workdir)
        except BuildError:
            continue
        try:
            insns = list(D.decode(text))
        except (ValueError, IndexError, D.UnresolvedLength):
            continue
        yield from insns


def _report(label, s):
    print(f"{label}: {s['total']} instructions, {s['exact']} named exactly")
    for k, v in s["general"].most_common():
        print(f"    {v:5d}  generalised  decoder={k[0]:26s} grammar={k[1]}")
    for k, v in s["wrong"].most_common():
        print(f"    {v:5d}  WRONG        decoder={k[0]:26s} grammar={k[1]}")
    for k, v in s["unclaimed"].most_common():
        print(f"    {v:5d}  no constructor of that length: {k}")


def main(argv):
    root = Path(__file__).resolve().parents[2]
    default = root / "data" / "languages" / "applegpu_derived.sinc"
    sinc = Path(argv[1]) if len(argv) > 1 else default
    index = by_length(constructors(sinc))
    print(f"{sum(len(v) for v in index.values())} constructors in {sinc}")
    _report("real binaries", check(index, kernel_insns(root / "test" / "kernels")))
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        try:
            insns = list(corpus_insns(td))
        except Exception as e:  # no cache and no toolchain
            print(f"shader corpus: unavailable ({type(e).__name__})")
            return 0
    _report("shader corpus", check(index, insns))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
