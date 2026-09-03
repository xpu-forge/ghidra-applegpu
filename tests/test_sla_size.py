"""The compiled grammar must stay inside Ghidra's decoder limit.

Ghidra caps the UNCOMPRESSED .sla stream at 16 MiB. The file on disk is far
smaller because it is zlib behind a four-byte `sla\\x04` header, so an on-disk
size tells you nothing -- exceeding the real cap fails at load time with
"Format violation in the .sla file", which sends you looking for corruption
rather than for size.

This matters here specifically because the G16 grammar is generated, and its
size moves with derivation work rather than with anyone's intent. It went from
44.3% of the cap to 57.3% when mnemonics started coming from the decoder: the
generator splits a pattern whenever one rectangle would otherwise cover several
operation names, and naming more forms means more splits. There are still 152
unnamed instructions in the corpus, so that trend has room to run.

The headroom gate is deliberately below the real cap, so the build fails while
there is still somewhere to go rather than at the moment nothing works.
"""

import zlib
from pathlib import Path

import pytest

LANGDIR = Path(__file__).resolve().parents[1] / "data" / "languages"
CAP = 16 * 1024 * 1024
WARN_FRACTION = 0.75


def _uncompressed(path):
    raw = path.read_bytes()
    if raw[:3] != b"sla":
        pytest.skip(f"{path.name} is not a sla container")
    return len(zlib.decompressobj().decompress(raw[4:]))


def _built():
    return sorted(LANGDIR.glob("*.sla"))


@pytest.mark.skipif(not _built(), reason="no .sla built; run sleigh first")
@pytest.mark.parametrize("path", _built(), ids=lambda p: p.name)
def test_under_the_hard_cap(path):
    size = _uncompressed(path)
    assert size < CAP, (
        f"{path.name} decompresses to {size:,} bytes, over Ghidra's "
        f"{CAP:,} limit. It will fail at load time with a format violation, "
        "which does not mention size."
    )


@pytest.mark.skipif(not _built(), reason="no .sla built; run sleigh first")
@pytest.mark.parametrize("path", _built(), ids=lambda p: p.name)
def test_headroom_remains(path):
    size = _uncompressed(path)
    assert size < CAP * WARN_FRACTION, (
        f"{path.name} is at {100 * size / CAP:.1f}% of the 16 MiB cap, past "
        f"the {100 * WARN_FRACTION:.0f}% headroom gate. The generated grammar "
        "grows as more instructions get named, because a rectangle covering "
        "several names has to be split. Reduce it or move the gate "
        "deliberately -- do not raise it to make a build pass."
    )
