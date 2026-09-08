"""No analyzer pass may be inert on the grammar M4 binaries actually load.

WHY THIS EXISTS. Every predicate in AppleGpuAnalyzer once matched G13
mnemonics only -- device_load, threadgroup_barrier, texture_sample, if_icmp --
while the derived G16 grammar, which is the language an M4 archive loads, says
load, barrier, tex, if. Four passes therefore annotated nothing on real M4 code
and reported success doing it, and a fifth advertised in the class header had
never been written at all.

tests/test_loader_end_to_end.py catches this behaviourally, but only for the
instructions its fixtures happen to contain, and only where Ghidra and the
Metal toolchain are both available. This is the static half: it reads the
mnemonics the analyzer matches straight out of the Java and the mnemonics the
grammars emit straight out of the .sinc files, and asserts every pass can still
see the G16 vocabulary. No Ghidra, no toolchain, no GPU -- so it runs
everywhere, including the CI job that cannot run the other one.

It deliberately does NOT pin a list of names. Pinning names would need editing
every time the grammar learns one, and would not have caught the original bug,
which was a whole pass matching a vocabulary the default variant never emits.
The invariant is coverage: each predicate must match at least one thing G16 can
actually produce.
"""

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ANALYZER = ROOT / "src" / "main" / "java" / "applegpu" / "AppleGpuAnalyzer.java"
LANGS = ROOT / "data" / "languages"

# The derived grammar: what an M4 binary loads, and the variant every decode
# figure in docs/VALIDATION.md is measured against.
G16_SINC = LANGS / "applegpu_derived.sinc"


def _emitted(path):
    """Mnemonics a .sinc can produce, from its constructor lines."""
    return set(re.findall(r"^:([a-zA-Z_0-9.?]+)", path.read_text(), re.M))


def _java():
    if not ANALYZER.exists():
        pytest.skip(f"missing {ANALYZER}")
    return ANALYZER.read_text()


def _literals(block):
    """Mnemonic string literals compared against inside a block of Java."""
    out = set()
    for m in re.finditer(
        r'"([a-z_0-9.]+)"\.equals\(mnemonic\)'
        r'|mnemonic\.equals\("([a-z_0-9.]+)"\)'
        r'|mnemonic\.startsWith\("([a-z_0-9.]+)"\)'
        r'|mnemonic\.endsWith\("([a-z_0-9.]+)"\)'
        r'|case "([a-z_0-9.]+)":',
        block,
    ):
        out.add(next(g for g in m.groups() if g))
    return out


def _predicate_blocks(java):
    """{method name: body} for each is*Op predicate."""
    blocks = {}
    for m in re.finditer(r"private boolean (is\w+Op)\(String mnemonic\) \{", java):
        start = m.end()
        depth = 1
        i = start
        while i < len(java) and depth:
            if java[i] == "{":
                depth += 1
            elif java[i] == "}":
                depth -= 1
            i += 1
        blocks[m.group(1)] = java[start:i]
    return blocks


def _matches(literal, emitted):
    """The analyzer uses prefix and suffix tests, so this is not equality."""
    return any(
        name == literal or name.startswith(literal) or name.endswith(literal)
        for name in emitted
    )


@pytest.fixture(scope="module")
def g16():
    if not G16_SINC.exists():
        pytest.skip(f"missing {G16_SINC}")
    names = _emitted(G16_SINC)
    assert len(names) > 50, f"only {len(names)} mnemonics parsed from {G16_SINC.name}"
    return names


def test_every_analyzer_pass_can_see_the_g16_grammar(g16):
    """The bug was a whole pass matching a vocabulary G16 never emits."""
    blocks = _predicate_blocks(_java())
    assert blocks, "no is*Op predicates found; has the analyzer been restructured?"
    inert = {}
    for name, body in blocks.items():
        lits = _literals(body)
        assert lits, f"{name} compares against no mnemonic literals"
        hits = {lit for lit in lits if _matches(lit, g16)}
        if not hits:
            inert[name] = sorted(lits)
    assert not inert, (
        "these analyzer passes match nothing the G16 grammar emits, so they are "
        f"inert on M4 code while reporting success: {inert}"
    )


def test_the_special_register_pass_is_keyed_on_rendered_names(g16):
    """It must not carry a register table of its own.

    It used to, the table disagreed with the decoder's, and the comment
    contradicted the operand printed beside it. The register names now come
    from the grammar, so the analyzer may hold CUDA equivalents keyed on those
    names and nothing else.
    """
    java = _java()
    assert "SR_NAMES" not in java, (
        "the analyzer has a special-register name table again. The names must "
        "come from the grammar, or the comment can disagree with the operand."
    )
    assert "SR_CUDA_EQUIV" in java, "the CUDA cross-reference has gone"
    keys = set(re.findall(r'SR_CUDA_EQUIV\.put\("([a-z_0-9.]+)"', java))
    assert keys, "SR_CUDA_EQUIV is keyed on something other than register names"
    # Those keys are register names rendered by the grammar, not mnemonics, so
    # the check is that they look like register names rather than opcodes.
    assert all("_" in k or "." in k for k in keys), sorted(keys)


def test_the_analyzer_still_covers_the_g13_grammar_too(g16):
    """Adding G16 must not have dropped G13: one analyzer serves the processor.

    The variants are separate languages and a user may open an M1 binary under
    G13 in the same Ghidra. A predicate that matched only G16 would move the
    bug rather than fix it.
    """
    g13 = set()
    for sinc in LANGS.glob("*.sinc"):
        if sinc.name in ("applegpu_derived.sinc", "applegpu_agx2.sinc"):
            continue
        g13 |= _emitted(sinc)
    if not g13:
        pytest.skip("no hand-written grammar present")
    blocks = _predicate_blocks(_java())
    inert = {
        name: sorted(_literals(body))
        for name, body in blocks.items()
        if not any(_matches(lit, g13) for lit in _literals(body))
    }
    assert not inert, f"these passes are inert on the G13 grammar: {inert}"
