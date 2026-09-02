"""Compile a Metal source string to native AGX bytes.

metal -> air -> metallib -> MTLBinaryArchive -> __TEXT,__text. The archive step
needs a real GPU, which is why anything using this must run on Apple Silicon.
"""

import hashlib
import os
import subprocess
from pathlib import Path

from agx_extract import ExtractError, extract_text

REPO = Path(__file__).resolve().parents[2]

# Compiling and archiving a shader takes about a second, and the tools here
# re-derive over the same corpus repeatedly. Native code is a pure function of
# the source, so it is cached by source hash. Set AGX_NO_CACHE=1 to bypass.
CACHE = Path(os.environ.get("AGX_DERIVE_CACHE", Path.home() / ".cache" / "agx-derive"))


class BuildError(RuntimeError):
    pass


_TOOLCHAIN = None


def toolchain_available():
    """Whether a Metal toolchain and GPU are usable here, probed once.

    Callers that would otherwise iterate the whole corpus should check this
    first: without it, a machine with no toolchain still pays a subprocess
    launch per shader, and a machine WITH one but no warm cache rebuilds
    everything -- which turned a test suite that runs in 0.06s into minutes.
    """
    global _TOOLCHAIN
    if _TOOLCHAIN is None:
        try:
            r = subprocess.run(
                ["xcrun", "-sdk", "macosx", "metal", "--version"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            _TOOLCHAIN = r.returncode == 0
        except Exception:
            _TOOLCHAIN = False
    return _TOOLCHAIN


def _run(cmd):
    """Run a toolchain command, or raise BuildError if it is not installed.

    Letting FileNotFoundError escape turns "no Metal toolchain here" into a
    test ERROR rather than a skip, which breaks CI on Linux where none of this
    can run.
    """
    try:
        return subprocess.run(cmd, capture_output=True, text=True)
    except (FileNotFoundError, OSError) as e:
        raise BuildError(f"{cmd[0]}: not available ({e})") from e


def build(src, name, workdir):
    """Native instruction bytes for `src`, or raise BuildError."""
    sha = hashlib.sha256(src.encode()).hexdigest()[:12]
    cached = CACHE / f"{sha}.bin"
    failed = CACHE / f"{sha}.fail"
    if not os.environ.get("AGX_NO_CACHE"):
        if cached.exists():
            return cached.read_bytes()
        if failed.exists():
            raise BuildError(failed.read_text())
    d = Path(workdir) / f"{name}.{sha}"
    d.mkdir(parents=True, exist_ok=True)
    msl, air, lib, arc = d / "s.metal", d / "s.air", d / "s.metallib", d / "s.bin"
    msl.write_text(src)
    r = _run(["xcrun", "-sdk", "macosx", "metal", "-c", str(msl), "-o", str(air)])
    if r.returncode:
        msg = f"metal: {r.stderr.strip()[:200]}"
        if not os.environ.get("AGX_NO_CACHE"):
            CACHE.mkdir(parents=True, exist_ok=True)
            failed.write_text(msg)
        raise BuildError(msg)
    r = _run(["xcrun", "-sdk", "macosx", "metallib", str(air), "-o", str(lib)])
    if r.returncode:
        raise BuildError(f"metallib: {r.stderr.strip()[:200]}")
    r = _run(
        [
            "swift",
            str(REPO / "scripts" / "generate_binary_archive.swift"),
            str(lib),
            str(arc),
        ]
    )
    if r.returncode or not arc.exists():
        raise BuildError(f"archive: {r.stderr.strip()[:200]}")
    try:
        text = extract_text(arc)
    except ExtractError as e:
        raise BuildError(f"extract: {e}") from e
    if not os.environ.get("AGX_NO_CACHE"):
        CACHE.mkdir(parents=True, exist_ok=True)
        cached.write_bytes(text)
    return text


def split(text):
    """(loads, body, store) -- the region between the loads and the store.

    Convenient for probes that only care about one instruction, and for
    recovering ground truth: a load's byte[3] is its destination and byte[4] its
    argument-table slot, and a store's byte[3] is the register it reads.
    """
    i = 64
    if text[i + 1 : i + 4].hex() == "a01006":
        i += 4
    loads = []
    while i < len(text) and text[i] == 0x67:
        loads.append((text[i + 3], text[i + 4]))
        i += 14
    j = i
    while j < len(text) and text[j] != 0xE7:
        j += 1
    return loads, text[i:j], text[j : j + 14]
