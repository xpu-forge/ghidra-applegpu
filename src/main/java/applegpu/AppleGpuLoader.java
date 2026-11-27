/* ###
 * Apple GPU (AGX) Loader for Ghidra
 *
 * Loads native GPU shader binaries from:
 * 1. Metal Binary Archives (fat binary magic 0xCBFEBABE wrapping Mach-O GPU dylibs)
 * 2. Standalone Mach-O GPU dylibs (cputype 0x1000013)
 * 3. Raw GPU binary blobs
 *
 * Features:
 * - Fat binary multi-architecture parsing with GPU generation auto-detection
 * - Full Mach-O load command processing (LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB)
 * - Symbol table parsing for shader entry point names
 * - Code section mapping (__text, __compute, __vertex, __fragment, __visible, __kernel)
 * - Multi-generation support (G13/G14/G15) with cpusubtype detection
 * - Raw binary fallback with heuristic instruction pattern detection
 *
 * Reference: dougallj/applegpu metal-archive-extractor.cpp
 * ###
 */
package applegpu;

import java.io.IOException;
import java.io.InputStream;
import java.util.*;

import ghidra.app.util.Option;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractLibrarySupportLoader;
import ghidra.app.util.opinion.Loader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class AppleGpuLoader extends AbstractLibrarySupportLoader {

    // long literals: these are compared against unsigned 32-bit magics widened
    // to long (readUnsignedInt / toUnsignedLong). As int constants, 0xCAFEBABE
    // etc. are negative and would sign-extend to 0xFFFFFFFFCAFEBABE on widening,
    // so the comparison never matched and findSupportedLoadSpecs returned nothing.
    private static final long METAL_FAT_MAGIC = 0xCBFEBABEL;
    private static final long FAT_MAGIC       = 0xCAFEBABEL;
    private static final long MH_MAGIC_64     = 0xFEEDFACFL;
    private static final int CPU_TYPE_APPLEGPU = 0x1000013;

    // Mach-O load commands
    private static final int LC_SEGMENT_64   = 0x19;
    // Section flag marking a section as containing only machine instructions.
    // At the nested level, section NAME alone is not a safe selector: several
    // metadata sections there are also called __compute.
    private static final int S_ATTR_PURE_INSTRUCTIONS = 0x80000000;
    // Bytes of fixed prologue at the head of a nested __TEXT,__text before the
    // first instruction. tools/derive decodes from exactly this offset
    // (realcov.ENTRY); disassembling from 0 instead renders the prologue as
    // seven junk instructions ahead of the real code.
    private static final int SHADER_ENTRY_OFFSET = 64;
    private static final int LC_SYMTAB       = 0x02;
    private static final int LC_DYSYMTAB     = 0x0B;
    private static final int LC_UUID         = 0x1B;
    private static final int LC_BUILD_VERSION = 0x32;

    // ---- GPU family selection from Mach-O cpusubtype --------------------
    // Empirically derived from macOS `file` ground truth across M1–M4
    //   (System framework metallibs, macOS 26.5):
    //     low nibble 0x3              -> AGX2 (M3 G15 / M4 G16)  -> G16
    //     low nibble 0x2, bit 0x80=0  -> AGX1 M1 (g13 g/s/d)     -> G13
    //     low nibble 0x2, bit 0x80=1  -> AGX1 M2 (g14 g/s/d)     -> G14
    //   observed: g13 {0x142,0x212,0x252}; g14 {0x192,0x1b2,0x1f2};
    //   AGX2 {0x53,0x73,0xa3,0xb3,0x113,0x123,0x143,0x153,0x163,0x193,0x1a3,0x1d3}.
    // AGX2-family subtypes map to G16 (applegpu_derived.sinc); the G15
    // variant (applegpu_agx2.sinc) is not auto-selected.
    // Returns null when the subtype is unrecognized.
    private static String variantForCpusubtype(int cpusubtype) {
        int s = cpusubtype & 0x00ffffff; // strip capability bits
        int nibble = s & 0xf;
        if (nibble == 0x3) {
            return "G16";
        }
        if (nibble == 0x2) {
            return ((s & 0x80) != 0) ? "G14" : "G13";
        }
        return null;
    }

    private static int variantRank(String v) {
        switch (v) {
            case "G16": return 4;
            case "G15": return 3;
            case "G14": return 2;
            case "G13": return 1;
            default:    return 0;
        }
    }

    /** GPU families present in the binary, newest first (G16 > G13). */
    private java.util.List<String> detectVariants(BinaryReader reader, ByteProvider provider,
            long magic, long magicBE) throws IOException {
        // newest-first; distinct variants always have distinct ranks
        java.util.TreeSet<String> set =
            new java.util.TreeSet<>((a, b) -> Integer.compare(variantRank(b), variantRank(a)));
        if (magicBE == METAL_FAT_MAGIC || magicBE == FAT_MAGIC) {
            BinaryReader be = new BinaryReader(provider, false);
            int nfat = be.readInt(4);
            for (int i = 0; i < nfat && i < 32; i++) {
                String v = variantForCpusubtype(be.readInt(8 + i * 20 + 4));
                if (v != null) set.add(v);
            }
        } else if (magic == MH_MAGIC_64 && provider.length() >= 12) {
            String v = variantForCpusubtype((int) reader.readUnsignedInt(8));
            if (v != null) set.add(v);
        }
        return new java.util.ArrayList<>(set);
    }

    /** The GPU family the chosen LoadSpec selected, e.g. "G16" (null if none). */
    private static String variantFromSettings(Loader.ImporterSettings settings) {
        try {
            String id = settings.loadSpec().getLanguageCompilerSpec().languageID.getIdAsString();
            int idx = id.lastIndexOf(':');
            return (idx >= 0) ? id.substring(idx + 1) : null;
        } catch (Exception e) {
            return null;
        }
    }

    @Override
    public String getName() {
        return "Apple GPU Binary";
    }

    @Override
    public int getTierPriority() {
        return 40; // Higher priority than built-in Mach-O loader (50)
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider)
            throws IOException {
        List<LoadSpec> loadSpecs = new ArrayList<>();
        BinaryReader reader = new BinaryReader(provider, true);

        if (provider.length() < 4) {
            return loadSpecs;
        }

        long magic = reader.readUnsignedInt(0);
        long magicBE = Integer.toUnsignedLong(Integer.reverseBytes((int) magic));

        boolean supported = false;

        if (magicBE == METAL_FAT_MAGIC || magicBE == FAT_MAGIC) {
            // Check if fat binary contains GPU slices
            BinaryReader beReader = new BinaryReader(provider, false);
            int nfat = beReader.readInt(4);
            if (nfat > 0 && nfat < 32) {
                int cputype = beReader.readInt(8);
                if (cputype == CPU_TYPE_APPLEGPU || magicBE == METAL_FAT_MAGIC) {
                    supported = true;
                }
            }
        }
        else if (magic == MH_MAGIC_64 && provider.length() >= 8) {
            long cputype = reader.readUnsignedInt(4);
            if (cputype == CPU_TYPE_APPLEGPU) {
                supported = true;
            }
        }
        else if (isRawGpuBinary(reader, provider.length())) {
            supported = true;
        }

        if (supported) {
            // Offer the GPU family/families actually present (per the
            // Mach-O cpusubtype), newest preferred, so an M3/M4 binary
            // lands on the AGX2 (G16) spec instead of always G13. Falls
            // back to the full family list when the subtype is unknown.
            java.util.List<String> variants = detectVariants(reader, provider, magic, magicBE);
            if (variants.isEmpty()) {
                variants = java.util.Arrays.asList("G16", "G15", "G14", "G13");
            }
            boolean first = true;
            for (String v : variants) {
                loadSpecs.add(new LoadSpec(this, 0,
                    new LanguageCompilerSpecPair("AppleGPU:LE:32:" + v, "default"), first));
                first = false;
            }
        }

        return loadSpecs;
    }

    @Override
    protected void load(Program program, Loader.ImporterSettings settings)
            throws CancelledException, IOException {

        ByteProvider provider = settings.provider();
        MessageLog log = settings.log();
        TaskMonitor monitor = settings.monitor();
        BinaryReader reader = new BinaryReader(provider, true);
        FlatProgramAPI api = new FlatProgramAPI(program, monitor);
        AddressSpace addressSpace = program.getAddressFactory().getDefaultAddressSpace();

        long magic = reader.readUnsignedInt(0);
        long magicBE = Integer.toUnsignedLong(Integer.reverseBytes((int) magic));

        String targetVariant = variantFromSettings(settings);

        if (magicBE == METAL_FAT_MAGIC || magicBE == FAT_MAGIC) {
            loadMetalBinaryArchive(reader, provider, api, addressSpace, program, monitor, log,
                targetVariant);
        } else if (magic == MH_MAGIC_64) {
            loadMachOGpuDylib(reader, provider, api, addressSpace, program, 0, monitor, log);
        } else {
            loadRawBinary(provider, api, addressSpace, program, monitor, log);
        }
    }

    /**
     * Load Metal Binary Archive (fat binary containing GPU slices).
     */
    private void loadMetalBinaryArchive(BinaryReader reader, ByteProvider provider,
            FlatProgramAPI api, AddressSpace addressSpace, Program program,
            TaskMonitor monitor, MessageLog log, String targetVariant) throws IOException {

        BinaryReader beReader = new BinaryReader(provider, false);
        int nfat = beReader.readInt(4);
        final long fatLen = provider.length();

        // nfat is read from the binary. A crafted count walks the slice table
        // off the end of the file; the table is 20 bytes per slice after an
        // 8-byte header, so anything that cannot fit is rejected outright
        // rather than discovered by an exception midway through the loop.
        if (nfat < 0 || (long) nfat * 20 + 8 > fatLen) {
            log.appendMsg("Metal Binary Archive: implausible slice count " + nfat
                + " for a " + fatLen + "-byte file; not loading");
            return;
        }

        log.appendMsg("Metal Binary Archive: " + nfat + " architecture slice(s); "
            + "target family " + (targetVariant != null ? targetVariant : "(default)"));

        // Pick the slice whose cpusubtype matches the chosen GPU family; fall
        // back to the first slice if none matches (e.g. unknown subtype).
        int chosenOffset = -1;
        int firstOffset = -1;
        for (int i = 0; i < nfat; i++) {
            int baseOff = 8 + i * 20;
            int cputype = beReader.readInt(baseOff);
            int cpusubtype = beReader.readInt(baseOff + 4);
            int offset = beReader.readInt(baseOff + 8);
            int size = beReader.readInt(baseOff + 12);
            String v = variantForCpusubtype(cpusubtype);

            log.appendMsg(String.format(
                "  Slice %d: cputype=0x%X cpusubtype=0x%X (%s) offset=0x%X size=0x%X",
                i, cputype, cpusubtype, (v != null ? v : "?"), offset, size));

            // A slice pointing outside the file is not a candidate. Without
            // this the offset reaches loadMachOGpuDylib as a base for every
            // subsequent read.
            long end = Integer.toUnsignedLong(offset) + Integer.toUnsignedLong(size);
            if (offset < 0 || size < 0 || end > fatLen) {
                log.appendMsg(String.format(
                    "  Slice %d lies outside the %d-byte file; ignored", i, fatLen));
                continue;
            }
            if (firstOffset < 0) firstOffset = offset;
            if (chosenOffset < 0 && targetVariant != null && targetVariant.equals(v)) {
                chosenOffset = offset;
            }
        }
        if (chosenOffset < 0) chosenOffset = firstOffset;
        if (chosenOffset >= 0) {
            loadMachOGpuDylib(reader, provider, api, addressSpace, program,
                chosenOffset, monitor, log);
        }
    }

    /**
     * Load a Mach-O GPU dylib with full load command processing.
     * Parses LC_SEGMENT_64 for code sections and LC_SYMTAB for shader function names.
     */
    private void loadMachOGpuDylib(BinaryReader reader, ByteProvider provider,
            FlatProgramAPI api, AddressSpace addressSpace, Program program,
            long baseOffset, TaskMonitor monitor, MessageLog log) throws IOException {

        long headerSize = 32; // sizeof(mach_header_64)
        int ncmds = reader.readInt(baseOffset + 16);
        int sizeofcmds = reader.readInt(baseOffset + 20);
        int flags = reader.readInt(baseOffset + 24);

        log.appendMsg(String.format("Mach-O GPU dylib: %d load commands, %d bytes, flags=0x%X",
            ncmds, sizeofcmds, flags));

        // First pass: load code sections
        long cmdOffset = baseOffset + headerSize;
        boolean foundCode = false;
        long symtabOffset = -1;
        int nsyms = 0;
        long strtabOffset = -1;
        int strtabSize = 0;

        for (int i = 0; i < ncmds; i++) {
            if (cmdOffset + 8 > provider.length()) break;

            int cmd = reader.readInt(cmdOffset);
            int cmdsize = reader.readInt(cmdOffset + 4);
            if (cmdsize < 8) break;

            if (cmd == LC_SEGMENT_64) {
                foundCode |= loadSegment64(reader, provider, api, addressSpace,
                    program, baseOffset, cmdOffset, log);
            }
            else if (cmd == LC_SYMTAB) {
                // LC_SYMTAB: cmd(4) + cmdsize(4) + symoff(4) + nsyms(4) + stroff(4) + strsize(4)
                int symoff = reader.readInt(cmdOffset + 8);
                nsyms = reader.readInt(cmdOffset + 12);
                int stroff = reader.readInt(cmdOffset + 16);
                strtabSize = reader.readInt(cmdOffset + 20);

                symtabOffset = baseOffset + symoff;
                strtabOffset = baseOffset + stroff;

                log.appendMsg(String.format("  LC_SYMTAB: %d symbols, strtab %d bytes",
                    nsyms, strtabSize));
            }
            else if (cmd == LC_UUID) {
                // Log the UUID for identification
                StringBuilder uuid = new StringBuilder();
                for (int b = 0; b < 16; b++) {
                    uuid.append(String.format("%02x", reader.readByte(cmdOffset + 8 + b) & 0xFF));
                    if (b == 3 || b == 5 || b == 7 || b == 9) uuid.append("-");
                }
                log.appendMsg("  LC_UUID: " + uuid);
            }
            else if (cmd == LC_BUILD_VERSION) {
                int platform = reader.readInt(cmdOffset + 8);
                int minos = reader.readInt(cmdOffset + 12);
                log.appendMsg(String.format("  LC_BUILD_VERSION: platform=%d minos=%d.%d.%d",
                    platform, (minos >> 16) & 0xFFFF, (minos >> 8) & 0xFF, minos & 0xFF));
            }

            cmdOffset += cmdsize;
        }

        // Second pass: parse symbol table and create function labels
        if (symtabOffset >= 0 && strtabOffset >= 0 && nsyms > 0) {
            parseSymbolTable(reader, api, addressSpace, program,
                symtabOffset, nsyms, strtabOffset, strtabSize, log);
        }

        if (!foundCode) {
            log.appendMsg("No code sections found, loading as raw binary");
            loadRawBinary(provider, api, addressSpace, program, monitor, log);
        }
    }

    /**
     * Load a LC_SEGMENT_64 and its sections.
     */
    private boolean loadSegment64(BinaryReader reader, ByteProvider provider,
            FlatProgramAPI api, AddressSpace addressSpace, Program program,
            long baseOffset, long cmdOffset, MessageLog log) throws IOException {

        String segname = readFixedString(reader, cmdOffset + 8, 16);
        long vmaddr = reader.readLong(cmdOffset + 24);
        long vmsize = reader.readLong(cmdOffset + 32);
        long fileoff = reader.readLong(cmdOffset + 40);
        long filesize = reader.readLong(cmdOffset + 48);
        int nsects = reader.readInt(cmdOffset + 64);

        log.appendMsg(String.format("  Segment '%s': vmaddr=0x%X vmsize=0x%X nsects=%d",
            segname, vmaddr, vmsize, nsects));

        boolean foundCode = false;
        long sectOffset = cmdOffset + 72;

        final long fileLen = provider.length();
        for (int s = 0; s < nsects; s++) {
            // The section header itself must be inside the file. nsects comes
            // from the binary, so a crafted value walks this loop off the end;
            // the reads below would then throw and abandon the whole load.
            if (sectOffset < 0 || sectOffset + 80 > fileLen) {
                log.appendMsg("    Truncated section table; stopping at section " + s);
                break;
            }
            String sectname = readFixedString(reader, sectOffset, 16);
            String sectSegname = readFixedString(reader, sectOffset + 16, 16);
            long sectAddr = reader.readLong(sectOffset + 32);
            long sectSize = reader.readLong(sectOffset + 40);
            long sectFileOff = reader.readInt(sectOffset + 48) & 0xFFFFFFFFL;

            boolean isCode = isCodeSection(sectSegname, sectname);
            boolean isData = sectname.trim().equals("__const") ||
                             sectname.trim().equals("__data");

            // DESCEND ONE LEVEL when this "code" section is really a container.
            // See findNestedText: the archive's __TEXT,__compute is a nested
            // Mach-O and the instructions are __TEXT,__text inside it. Without
            // this the loader maps the inner object's header and Ghidra
            // disassembles the magic number.
            // A multi-shader archive concatenates ONE nested Mach-O per
            // pipeline inside this same section, so collect all of them. Taking
            // only the first showed one shader and hid the rest, which is the
            // normal case for a real application's archive.
            List<long[]> nested = new ArrayList<>();
            if (isCode && sectSize > 0) {
                // SCAN for the nested headers rather than stepping by the
                // extent their load commands describe. The objects are padded
                // apart -- in a three-shader archive the segments end 0x658
                // after each header while the next header is 0x6a0 on -- so
                // stepping by the extent lands in the padding, finds no magic
                // and stops after the first shader.
                //
                // A magic number alone is a weak signal, so a candidate only
                // counts if findNestedText also finds a pure-instruction
                // __TEXT,__text inside it. The step is 8 bytes over a section
                // measured in kilobytes.
                long secStart = baseOffset + sectFileOff;
                long secEnd = secStart + sectSize;
                for (long cursor = secStart; cursor + 32 <= secEnd; cursor += 8) {
                    if (reader.readUnsignedInt(cursor) != MH_MAGIC_64) {
                        continue;
                    }
                    long[] inner = findNestedText(reader, provider, cursor);
                    if (inner == null) {
                        continue;
                    }
                    nested.add(new long[] { inner[0], inner[1], cursor });
                    long extent = nestedExtent(reader, provider, cursor);
                    if (extent > 8) {
                        cursor += extent - 8;  // the loop adds 8 back
                    }
                }
                if (!nested.isEmpty()) {
                    log.appendMsg(String.format(
                        "    Section '%s,%s' is a container of %d nested Mach-O "
                        + "object(s); descending to __TEXT,__text in each",
                        sectSegname, sectname, nested.size()));
                }
            }

            log.appendMsg(String.format("    Section '%s,%s': addr=0x%X size=0x%X%s",
                sectSegname, sectname, sectAddr, sectSize,
                isCode ? " [CODE]" : (isData ? " [DATA]" : "")));

            // sectFileOff and sectSize are attacker-controlled: both are read
            // straight out of the binary and sectSize is a 64-bit field. Passed
            // to createMemoryBlock unchecked, a crafted size is an allocation
            // request of that many bytes, and an OutOfMemoryError is an Error
            // rather than an Exception so the catch below would not hold it.
            // The file is memory-safe either way -- this is availability, not
            // corruption -- but SECURITY.md claimed a bounds check that did not
            // exist, so here it is.
            // sectAddr is equally attacker-controlled and reaches
            // addressSpace.getAddress() below, which throws
            // AddressOutOfBoundsException for anything outside a 32-bit space.
            // That call sits before the try, so an unchecked value aborted the
            // whole import rather than skipping one section -- found by feeding
            // the loader a crafted addr, not by reading the code.
            long maxAddr = addressSpace.getMaxAddress().getOffset();
            boolean addrOk = sectAddr >= 0 && sectAddr <= maxAddr
                && sectSize <= maxAddr - sectAddr + 1;
            boolean inFile = sectFileOff >= 0 && sectSize >= 0
                && baseOffset >= 0
                && baseOffset + sectFileOff >= 0
                && baseOffset + sectFileOff + sectSize <= fileLen
                && addrOk;
            if ((isCode || isData) && sectSize > 0 && !inFile) {
                log.appendMsg(String.format(
                    "    Section '%s,%s' claims addr 0x%X offset 0x%X size 0x%X, "
                    + "outside a %d-byte file or a %d-byte address space; skipped",
                    sectSegname, sectname, sectAddr, baseOffset + sectFileOff,
                    sectSize, fileLen, maxAddr + 1));
            }
            if (!nested.isEmpty() && inFile) {
                // One block per shader. The address is offset by the nested
                // object's own position inside the section, so blocks derived
                // from disjoint file regions cannot overlap.
                long secStart = baseOffset + sectFileOff;
                int k = 0;
                for (long[] inner : nested) {
                    long textOff = inner[0];
                    long textSize = inner[1];
                    long delta = textOff - secStart;
                    if (textSize <= 0 || delta < 0
                            || textOff + textSize > fileLen
                            || sectAddr + delta + textSize > maxAddr + 1) {
                        log.appendMsg(String.format(
                            "      nested object %d does not fit; skipped", k));
                        k++;
                        continue;
                    }
                    String blockName = nested.size() == 1
                        ? sectname.trim()
                        : sectname.trim() + "_" + k;
                    Address addr = addressSpace.getAddress(sectAddr + delta);
                    try (InputStream is = provider.getInputStream(textOff)) {
                        MemoryBlock block =
                            api.createMemoryBlock(blockName, addr, is, textSize, false);
                        block.setRead(true);
                        block.setWrite(false);
                        block.setExecute(true);
                        // The first SHADER_ENTRY_OFFSET bytes are prologue;
                        // pointing the entry at the block start makes Ghidra
                        // render them as junk instructions ahead of the code.
                        Address entry = textSize > SHADER_ENTRY_OFFSET
                            ? addr.add(SHADER_ENTRY_OFFSET) : addr;
                        api.createFunction(entry, blockName + "_entry");
                        api.addEntryPoint(entry);
                        foundCode = true;
                        log.appendMsg(String.format(
                            "      shader %d: __TEXT,__text at 0x%X size 0x%X -> %s",
                            k, textOff, textSize, addr));
                    } catch (Exception e) {
                        log.appendMsg("      Failed to create memory block: " + e.getMessage());
                    }
                    k++;
                }
            } else if ((isCode || isData) && sectSize > 0 && inFile) {
                Address addr = addressSpace.getAddress(sectAddr);
                try (InputStream is = provider.getInputStream(baseOffset + sectFileOff)) {
                    String blockName = sectname.trim();
                    MemoryBlock block = api.createMemoryBlock(blockName, addr, is, sectSize, false);
                    block.setRead(true);
                    block.setWrite(!isCode);
                    block.setExecute(isCode);

                    if (isCode) {
                        api.createFunction(addr, blockName + "_entry");
                        api.addEntryPoint(addr);
                        foundCode = true;
                    }
                } catch (Exception e) {
                    log.appendMsg("    Failed to create memory block: " + e.getMessage());
                }
            }

            sectOffset += 80;
        }

        return foundCode;
    }

    /**
     * Parse the Mach-O symbol table (LC_SYMTAB) and create function labels.
     *
     * nlist_64 structure (16 bytes each):
     *   uint32_t n_strx   — string table index
     *   uint8_t  n_type   — type flag
     *   uint8_t  n_sect   — section number
     *   uint16_t n_desc   — description
     *   uint64_t n_value  — value (address)
     */
    private void parseSymbolTable(BinaryReader reader, FlatProgramAPI api,
            AddressSpace addressSpace, Program program,
            long symtabOffset, int nsyms, long strtabOffset, int strtabSize,
            MessageLog log) {

        int functionsCreated = 0;
        int symbolsParsed = 0;

        for (int i = 0; i < nsyms; i++) {
            try {
                long nlistOff = symtabOffset + (long) i * 16;
                int n_strx = reader.readInt(nlistOff);
                int n_type = reader.readByte(nlistOff + 4) & 0xFF;
                int n_sect = reader.readByte(nlistOff + 5) & 0xFF;
                int n_desc = reader.readShort(nlistOff + 6) & 0xFFFF;
                long n_value = reader.readLong(nlistOff + 8);

                // Read symbol name from string table
                String name = "";
                if (n_strx > 0 && n_strx < strtabSize) {
                    name = readNullTermString(reader, strtabOffset + n_strx, 256);
                }

                if (name.isEmpty()) continue;
                symbolsParsed++;

                // N_SECT type (symbol defined in a section) = 0x0E or (n_type & 0x0E) != 0
                boolean isDefined = (n_type & 0x0E) != 0;
                boolean isExternal = (n_type & 0x01) != 0;

                if (isDefined && n_value != 0) {
                    Address addr = addressSpace.getAddress(n_value);

                    // Strip leading underscore (Mach-O convention)
                    String cleanName = name.startsWith("_") ? name.substring(1) : name;

                    try {
                        // Create or rename function at symbol address
                        if (program.getListing().getFunctionAt(addr) != null) {
                            program.getListing().getFunctionAt(addr)
                                .setName(cleanName, SourceType.IMPORTED);
                        } else {
                            api.createFunction(addr, cleanName);
                        }
                        api.addEntryPoint(addr);

                        // Add plate comment with shader info
                        String shaderType = inferShaderType(cleanName);
                        if (shaderType != null) {
                            program.getListing().setComment(addr,
                                ghidra.program.model.listing.CodeUnit.PLATE_COMMENT,
                                "=== " + shaderType + " Shader: " + cleanName + " ===");
                        }

                        functionsCreated++;
                    } catch (Exception e) {
                        log.appendMsg("    Warning: could not create function '" +
                            cleanName + "': " + e.getMessage());
                    }
                }

                log.appendMsg(String.format("    Symbol[%d]: '%s' type=0x%02X sect=%d value=0x%X%s",
                    i, name, n_type, n_sect, n_value,
                    isDefined ? " DEFINED" : ""));

            } catch (IOException e) {
                break;
            }
        }

        log.appendMsg(String.format("  Parsed %d symbols, created %d functions",
            symbolsParsed, functionsCreated));
    }

    /**
     * Infer shader type from function name.
     */
    private String inferShaderType(String name) {
        String lower = name.toLowerCase();
        if (lower.contains("kernel") || lower.contains("compute")) return "Compute";
        if (lower.contains("vertex") || lower.contains("vert")) return "Vertex";
        if (lower.contains("fragment") || lower.contains("frag")) return "Fragment";
        if (lower.contains("mesh")) return "Mesh";
        if (lower.contains("tile")) return "Tile";
        return null;
    }

    /**
     * Load a raw GPU binary blob.
     */
    private void loadRawBinary(ByteProvider provider, FlatProgramAPI api,
            AddressSpace addressSpace, Program program,
            TaskMonitor monitor, MessageLog log) throws IOException {

        long size = provider.length();
        Address addr = addressSpace.getAddress(0);

        try (InputStream is = provider.getInputStream(0)) {
            MemoryBlock block = api.createMemoryBlock("gpu_code", addr, is, size, false);
            block.setRead(true);
            block.setExecute(true);
            block.setWrite(false);

            api.createFunction(addr, "shader_main");
            api.addEntryPoint(addr);
        } catch (Exception e) {
            log.appendMsg("Failed to load raw binary: " + e.getMessage());
        }
    }

    /**
     * Is this section GPU instructions?
     *
     * The test is on the segment AND the section, not the section alone. Apple's
     * GPU dylibs put their compiler metadata in sections that are also called
     * "__compute" -- __GPU_METADATA,__compute, __GPU_LD_MD,__compute,
     * __GPU_ARCH_LD_MD,__compute and __GPU_STATS_MD,__compute -- and every one
     * of those is FlatBuffers data, not code. Matching on the section name alone
     * mapped all of them executable.
     *
     * That is not a cosmetic problem. Across the thirteen M4-class binaries in
     * test/kernels the real code (__TEXT,__text) totals about 4.9 KB while the
     * metadata sections total about 9.5 KB, so roughly two thirds of everything
     * the module "successfully disassembled" in those files was never code, and
     * any coverage figure computed over it was measuring the disassembly of
     * serialised metadata.
     *
     * Only __TEXT carries instructions. Within it, Apple's compiler emits
     * __text; the other names are kept because shader libraries built for other
     * stages do use them (some keep all their code in __visible).
     */
    /**
     * Locate __TEXT,__text with the pure-instructions attribute inside a
     * Mach-O that begins at {@code objOffset}, or return null.
     *
     * WHY THIS EXISTS. A Metal Binary Archive nests: the APPLEGPU slice is a
     * Mach-O whose __TEXT,__compute section is ITSELF a Mach-O, and the native
     * GPU instructions are __TEXT,__text inside that inner object. Mapping the
     * outer __compute maps a Mach-O header, its load commands and four
     * metadata blobs; Ghidra then disassembles the magic number and stops. The
     * whole grammar decodes the inner bytes perfectly and a user importing an
     * archive saw one UNKNOWN instruction, because every decode figure in this
     * repository is measured on already-extracted bodies and none of them went
     * through this loader.
     *
     * Section name is not a safe selector at the nested level -- several
     * metadata sections there are also called __compute -- so this matches
     * segment __TEXT, section __text, and requires S_ATTR_PURE_INSTRUCTIONS.
     * That is the same rule tools/derive/agx_extract.py uses.
     *
     * @return {@code {absoluteFileOffset, size, vmAddr}} or null
     */
    private long[] findNestedText(BinaryReader reader, ByteProvider provider,
            long objOffset) throws IOException {
        long fileLen = provider.length();
        if (objOffset < 0 || objOffset + 32 > fileLen) {
            return null;
        }
        if (reader.readUnsignedInt(objOffset) != MH_MAGIC_64) {
            return null;
        }
        int ncmds = reader.readInt(objOffset + 16);
        if (ncmds < 0 || ncmds > 4096) {
            return null;
        }
        long cmd = objOffset + 32;
        for (int c = 0; c < ncmds; c++) {
            if (cmd + 8 > fileLen) {
                return null;
            }
            int cmdType = reader.readInt(cmd);
            int cmdSize = reader.readInt(cmd + 4);
            if (cmdSize <= 0) {
                return null;
            }
            if (cmdType == LC_SEGMENT_64 && cmd + 72 <= fileLen) {
                int nsects = reader.readInt(cmd + 64);
                long so = cmd + 72;
                for (int i = 0; i < nsects && so + 80 <= fileLen; i++, so += 80) {
                    String sect = readFixedString(reader, so, 16).trim();
                    // segname from the SECTION header (+16), not the segment
                    // command. This nested object has one LC_SEGMENT_64 whose
                    // command segname is the empty string, with the real names
                    // carried per section -- reading it from the command yields
                    // "" for every section and the __TEXT test never matches.
                    String seg = readFixedString(reader, so + 16, 16).trim();
                    if (!"__TEXT".equals(seg) || !"__text".equals(sect)) {
                        continue;
                    }
                    int flags = reader.readInt(so + 64);
                    if ((flags & S_ATTR_PURE_INSTRUCTIONS) == 0) {
                        continue;
                    }
                    long vmAddr = reader.readLong(so + 32);
                    long size = reader.readLong(so + 40);
                    long off = reader.readInt(so + 48) & 0xFFFFFFFFL;
                    if (size <= 0 || objOffset + off + size > fileLen) {
                        return null;
                    }
                    return new long[] { objOffset + off, size, vmAddr };
                }
            }
            cmd += cmdSize;
        }
        return null;
    }

    /**
     * Total file extent of the Mach-O at {@code objOffset}, or -1.
     *
     * Used to step from one nested object to the next. A multi-shader archive
     * concatenates one nested Mach-O per pipeline inside the SAME outer
     * __TEXT,__compute section, so stopping after the first one hides every
     * shader but the first -- which is the common case for a real application's
     * archive, not an edge case.
     */
    private long nestedExtent(BinaryReader reader, ByteProvider provider, long objOffset)
            throws IOException {
        long fileLen = provider.length();
        if (objOffset < 0 || objOffset + 32 > fileLen
                || reader.readUnsignedInt(objOffset) != MH_MAGIC_64) {
            return -1;
        }
        int ncmds = reader.readInt(objOffset + 16);
        if (ncmds < 0 || ncmds > 4096) {
            return -1;
        }
        long end = 0;
        long cmd = objOffset + 32;
        for (int c = 0; c < ncmds; c++) {
            if (cmd + 8 > fileLen) {
                return -1;
            }
            int cmdType = reader.readInt(cmd);
            int cmdSize = reader.readInt(cmd + 4);
            if (cmdSize <= 0) {
                return -1;
            }
            if (cmdType == LC_SEGMENT_64 && cmd + 72 <= fileLen) {
                long segOff = reader.readLong(cmd + 40);
                long segSize = reader.readLong(cmd + 48);
                if (segOff >= 0 && segSize >= 0) {
                    end = Math.max(end, segOff + segSize);
                }
            }
            cmd += cmdSize;
        }
        return end > 0 ? end : -1;
    }

    private boolean isCodeSection(String segname, String name) {
        if (!"__TEXT".equals(segname.trim())) {
            return false;
        }
        String trimmed = name.trim();
        return trimmed.equals("__text") || trimmed.equals("__compute") ||
               trimmed.equals("__vertex") || trimmed.equals("__fragment") ||
               trimmed.equals("__visible") || trimmed.equals("__kernel");
    }

    /**
     * Heuristic: check if this looks like a raw GPU binary.
     */
    private boolean isRawGpuBinary(BinaryReader reader, long length) {
        if (length < 4 || length > 0x1000000) return false;
        try {
            // Check if file ends with a stop instruction (0x88 0xXX)
            if (length >= 2) {
                int lastWord = reader.readUnsignedShort(length - 2);
                if ((lastWord & 0xFF) == 0x88) return true;
            }
            // Check for common prologue: get_sr (0x72) near start
            if (length >= 4) {
                int firstByte = reader.readByte(0) & 0xFF;
                if (firstByte == 0x72) return true;
            }
        } catch (IOException e) { }
        return false;
    }

    private String readFixedString(BinaryReader reader, long offset, int maxLen)
            throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < maxLen; i++) {
            byte b = reader.readByte(offset + i);
            if (b == 0) break;
            sb.append((char) b);
        }
        return sb.toString();
    }

    private String readNullTermString(BinaryReader reader, long offset, int maxLen)
            throws IOException {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < maxLen; i++) {
            byte b = reader.readByte(offset + i);
            if (b == 0) break;
            sb.append((char) b);
        }
        return sb.toString();
    }

    @Override
    public List<Option> getDefaultOptions(ByteProvider provider,
            LoadSpec loadSpec, DomainObject domainObject, boolean isLoadIntoProgram,
            boolean isAddToProgram) {
        return new ArrayList<>();
    }

    @Override
    public String validateOptions(ByteProvider provider, LoadSpec loadSpec,
            List<Option> options, Program program) {
        return null;
    }
}
