/* ###
 * Apple GPU (AGX) Loader for Ghidra
 *
 * Loads native GPU shader binaries from:
 * 1. Metal Binary Archives (fat binary magic 0xCBFEBABE wrapping Mach-O GPU dylibs)
 * 2. Standalone Mach-O GPU dylibs (cputype 0x1000013)
 * 3. Raw GPU binary blobs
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
import ghidra.app.util.opinion.LoadSpec;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class AppleGpuLoader extends AbstractLibrarySupportLoader {

    /** Fat binary magic (big-endian) wrapping multiple GPU architecture slices */
    private static final int FAT_MAGIC = 0xCAFEBABE;
    /** Metal Binary Archive fat magic (big-endian) */
    private static final int METAL_FAT_MAGIC = 0xCBFEBABE;
    /** Mach-O 64-bit magic (little-endian) */
    private static final int MH_MAGIC_64 = 0xFEEDFACF;
    /** Apple GPU cputype in Mach-O headers */
    private static final int CPU_TYPE_APPLEGPU = 0x1000013;
    /** Mach-O file type for GPU dylibs */
    private static final int MH_GPU_DYLIB = 0xF;

    @Override
    public String getName() {
        return "Apple GPU Binary";
    }

    @Override
    public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider)
            throws IOException {
        List<LoadSpec> loadSpecs = new ArrayList<>();
        BinaryReader reader = new BinaryReader(provider, true); // little-endian

        if (provider.length() < 4) {
            return loadSpecs;
        }

        long magic = reader.readUnsignedInt(0);
        long magicBE = Integer.toUnsignedLong(Integer.reverseBytes((int) magic));

        boolean supported = false;

        // Check for Metal Binary Archive fat binary
        if (magicBE == METAL_FAT_MAGIC) {
            supported = true;
        }
        // Check for standard Mach-O with GPU cputype
        else if (magic == MH_MAGIC_64 && provider.length() >= 8) {
            long cputype = reader.readUnsignedInt(4);
            if (cputype == CPU_TYPE_APPLEGPU) {
                supported = true;
            }
        }
        // Check for raw GPU binary — heuristic: look for common instruction patterns
        else if (isRawGpuBinary(reader, provider.length())) {
            supported = true;
        }

        if (supported) {
            loadSpecs.add(new LoadSpec(this, 0,
                new LanguageCompilerSpecPair("AppleGPU:LE:32:G13", "default"),
                true));
        }

        return loadSpecs;
    }

    @Override
    protected void load(ByteProvider provider, LoadSpec loadSpec,
            List<Option> options, Program program, TaskMonitor monitor,
            MessageLog log) throws CancelledException, IOException {

        BinaryReader reader = new BinaryReader(provider, true);
        FlatProgramAPI api = new FlatProgramAPI(program, monitor);
        AddressSpace addressSpace = program.getAddressFactory().getDefaultAddressSpace();

        long magic = reader.readUnsignedInt(0);
        long magicBE = Integer.toUnsignedLong(Integer.reverseBytes((int) magic));

        if (magicBE == METAL_FAT_MAGIC) {
            loadMetalBinaryArchive(reader, provider, api, addressSpace, program, monitor, log);
        } else if (magic == MH_MAGIC_64) {
            loadMachOGpuDylib(reader, provider, api, addressSpace, program, 0, monitor, log);
        } else {
            loadRawBinary(provider, api, addressSpace, program, monitor, log);
        }
    }

    /**
     * Load a Metal Binary Archive (fat binary containing Mach-O GPU dylib slices).
     * Format:
     *   4 bytes: magic (0xCBFEBABE, big-endian)
     *   4 bytes: nfat_arch (big-endian)
     *   For each arch:
     *     4 bytes: cputype (big-endian)
     *     4 bytes: cpusubtype (big-endian)
     *     4 bytes: offset (big-endian)
     *     4 bytes: size (big-endian)
     *     4 bytes: align (big-endian)
     */
    private void loadMetalBinaryArchive(BinaryReader reader, ByteProvider provider,
            FlatProgramAPI api, AddressSpace addressSpace, Program program,
            TaskMonitor monitor, MessageLog log) throws IOException {

        BinaryReader beReader = new BinaryReader(provider, false); // big-endian for fat header
        int nfat = beReader.readInt(4);

        log.appendMsg("Metal Binary Archive: " + nfat + " architecture slice(s)");

        // Load the first GPU slice (TODO: let user select generation)
        for (int i = 0; i < nfat; i++) {
            int baseOff = 8 + i * 20;
            int cputype = beReader.readInt(baseOff);
            int offset = beReader.readInt(baseOff + 8);
            int size = beReader.readInt(baseOff + 12);

            log.appendMsg(String.format("  Slice %d: cputype=0x%X offset=0x%X size=0x%X",
                i, cputype, offset, size));

            // Load the first slice as a Mach-O
            if (i == 0) {
                loadMachOGpuDylib(reader, provider, api, addressSpace, program,
                    offset, monitor, log);
            }
        }
    }

    /**
     * Load a Mach-O GPU dylib from the given offset in the provider.
     * Parses load commands to find __TEXT sections containing native GPU code.
     */
    private void loadMachOGpuDylib(BinaryReader reader, ByteProvider provider,
            FlatProgramAPI api, AddressSpace addressSpace, Program program,
            long baseOffset, TaskMonitor monitor, MessageLog log) throws IOException {

        // Mach-O 64-bit header: magic(4) + cputype(4) + cpusubtype(4) +
        // filetype(4) + ncmds(4) + sizeofcmds(4) + flags(4) + reserved(4) = 32 bytes
        long headerSize = 32;
        int ncmds = reader.readInt(baseOffset + 16);
        int sizeofcmds = reader.readInt(baseOffset + 20);

        log.appendMsg(String.format("Mach-O GPU dylib: %d load commands, %d bytes",
            ncmds, sizeofcmds));

        long cmdOffset = baseOffset + headerSize;
        boolean foundCode = false;

        for (int i = 0; i < ncmds; i++) {
            int cmd = reader.readInt(cmdOffset);
            int cmdsize = reader.readInt(cmdOffset + 4);

            // LC_SEGMENT_64 = 0x19
            if (cmd == 0x19) {
                String segname = readFixedString(reader, cmdOffset + 8, 16);
                long vmaddr = reader.readLong(cmdOffset + 24);
                long vmsize = reader.readLong(cmdOffset + 32);
                long fileoff = reader.readLong(cmdOffset + 40);
                long filesize = reader.readLong(cmdOffset + 48);
                int nsects = reader.readInt(cmdOffset + 64);

                log.appendMsg(String.format("  Segment '%s': vmaddr=0x%X vmsize=0x%X nsects=%d",
                    segname, vmaddr, vmsize, nsects));

                // Parse sections within segment
                long sectOffset = cmdOffset + 72; // section_64 starts after segment header
                for (int s = 0; s < nsects; s++) {
                    String sectname = readFixedString(reader, sectOffset, 16);
                    String sectSegname = readFixedString(reader, sectOffset + 16, 16);
                    long sectAddr = reader.readLong(sectOffset + 32);
                    long sectSize = reader.readLong(sectOffset + 40);
                    long sectFileOff = reader.readInt(sectOffset + 48) & 0xFFFFFFFFL;

                    log.appendMsg(String.format("    Section '%s,%s': addr=0x%X size=0x%X",
                        sectSegname, sectname, sectAddr, sectSize));

                    // Load code sections
                    if (isCodeSection(sectname)) {
                        Address addr = addressSpace.getAddress(sectAddr);
                        try (InputStream is = provider.getInputStream(
                                baseOffset + sectFileOff)) {
                            MemoryBlock block = api.createMemoryBlock(
                                sectname.trim(), addr, is, sectSize, false);
                            block.setRead(true);
                            block.setExecute(true);
                            block.setWrite(false);

                            // Create entry point function
                            api.createFunction(addr, sectname.trim() + "_entry");
                            foundCode = true;
                        } catch (Exception e) {
                            log.appendMsg("Failed to create memory block: " + e.getMessage());
                        }
                    }

                    sectOffset += 80; // sizeof(section_64) = 80
                }
            }
            // LC_SYMTAB = 0x02
            else if (cmd == 0x02) {
                // TODO: parse symbol table for shader entry point names
                log.appendMsg("  Found LC_SYMTAB — shader symbols available");
            }

            cmdOffset += cmdsize;
        }

        if (!foundCode) {
            // Fallback: load entire file as raw code
            log.appendMsg("No code sections found, loading as raw binary");
            loadRawBinary(provider, api, addressSpace, program, monitor, log);
        }
    }

    /**
     * Load a raw GPU binary blob (no Mach-O wrapper).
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
     * Check if a Mach-O section name indicates GPU code.
     */
    private boolean isCodeSection(String name) {
        String trimmed = name.trim();
        return trimmed.equals("__text") ||
               trimmed.equals("__compute") ||
               trimmed.equals("__vertex") ||
               trimmed.equals("__fragment");
    }

    /**
     * Heuristic: check if this looks like a raw GPU binary.
     * Look for common AGX instruction patterns (stop=0x88, nop=0x0000).
     */
    private boolean isRawGpuBinary(BinaryReader reader, long length) {
        if (length < 4 || length > 0x1000000) { // Max 16MB
            return false;
        }
        try {
            // Check if file ends with a stop instruction (0x88 0x00)
            if (length >= 2) {
                int lastWord = reader.readUnsignedShort(length - 2);
                if ((lastWord & 0xFF) == 0x88) {
                    return true;
                }
            }
        } catch (IOException e) {
            // Not a valid binary
        }
        return false;
    }

    /**
     * Read a fixed-length null-terminated string from the binary.
     */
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

    @Override
    public List<Option> getDefaultOptions(ByteProvider provider,
            LoadSpec loadSpec, DomainObject domainObject, boolean isLoadIntoProgram) {
        return super.getDefaultOptions(provider, loadSpec, domainObject, isLoadIntoProgram);
    }

    @Override
    public String validateOptions(ByteProvider provider, LoadSpec loadSpec,
            List<Option> options, Program program) {
        return super.validateOptions(provider, loadSpec, options, program);
    }
}
