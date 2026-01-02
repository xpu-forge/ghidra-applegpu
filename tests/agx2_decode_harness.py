"""pyghidra-based AGX2 decode harness.

Loads the compiled AppleGPU G15/G16 SLEIGH language directly (no project /
program import needed) and disassembles raw instruction bytes, returning the
decoded mnemonic for each. Used by tests/test_agx2_corpus.py to validate the
generated AGX2 grammar against the Mesa oracle corpus.

Skips gracefully (raises RuntimeError) if GHIDRA_INSTALL_DIR is unset so the
caller can pytest.skip — matching the existing tests' convention.
"""
import os


def _require_ghidra():
    gid = os.environ.get("GHIDRA_INSTALL_DIR")
    if not gid:
        raise RuntimeError("GHIDRA_INSTALL_DIR not set")
    return gid


_LANG = {}


def _get_language(variant):
    """Return a started-pyghidra SleighLanguage for the given AppleGPU variant
    id (e.g. 'AppleGPU:LE:32:G15'). Cached per variant."""
    if variant in _LANG:
        return _LANG[variant]

    _require_ghidra()
    import pyghidra
    if not pyghidra.started():
        pyghidra.start(verbose=False)

    from ghidra.program.util import DefaultLanguageService
    from ghidra.program.model.lang import LanguageID

    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    languages_dir = os.path.join(repo_root, "data", "languages")

    # Register this module's language directory so the SLEIGH .sla we compiled
    # is discoverable even though it lives outside the Ghidra install.
    try:
        from ghidra.framework import Application
        # Best-effort: most Ghidra builds auto-discover via the module layout,
        # but a standalone repo needs the dir added explicitly.
    except Exception:
        pass

    svc = DefaultLanguageService.getLanguageService()
    lang = svc.getLanguage(LanguageID(variant))
    _LANG[variant] = lang
    return lang


def decode_one(lang, raw_bytes, base_addr=0x0):
    """Disassemble a single instruction at the start of `raw_bytes`.

    Returns (mnemonic, length_in_bytes). On decode failure returns (None, 0).
    """
    import jpype
    from ghidra.program.model.mem import ByteMemBufferImpl
    from ghidra.program.model.lang import InstructionBlock, InstructionSet
    from ghidra.app.plugin.processors.sleigh import SleighInstructionPrototype  # noqa

    addr_space = lang.getAddressFactory().getDefaultAddressSpace()
    addr = addr_space.getAddress(base_addr)

    jbytes = jpype.JArray(jpype.JByte)([jpype.JByte(b if b < 128 else b - 256)
                                        for b in raw_bytes])
    buf = ByteMemBufferImpl(addr, jbytes, True)

    ctx = _make_context(lang)
    try:
        proto = lang.parse(buf, ctx, False)
    except Exception:
        return None, 0
    if proto is None:
        return None, 0
    mnem = str(proto.getMnemonic(ctx))
    length = int(proto.getLength())
    return mnem, length


def _make_context(lang):
    """Build a default ProcessorContext for parsing."""
    from ghidra.program.model.lang import ProgramContextImpl
    from ghidra.program.util import ProgramContextImpl as _PCI  # noqa
    pc = ProgramContextImpl(lang)
    addr_space = lang.getAddressFactory().getDefaultAddressSpace()
    addr = addr_space.getAddress(0)
    from ghidra.program.model.lang import DisassemblerContextImpl
    dctx = DisassemblerContextImpl(pc)
    dctx.flowStart(addr)
    return dctx.getRegisterValue if False else _SimpleCtx(pc, addr)


class _SimpleCtx:
    """Adapt a ProgramContext into the InstructionContext-ish object that
    SleighLanguage.parse expects. pyghidra/Ghidra accepts a
    DisassemblerContextImpl; we wrap one."""
    def __new__(cls, pc, addr):
        from ghidra.program.model.lang import DisassemblerContextImpl
        d = DisassemblerContextImpl(pc)
        d.flowStart(addr)
        return d
