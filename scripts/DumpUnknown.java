// Ghidra script: Measure true decode coverage using linear disassembly
//
// Disassembles from all section starts (including __compute which Ghidra's
// Mach-O loader may not mark as executable), follows control flow, and
// reports instruction + byte level coverage.
//
// @category AppleGPU
// @author ghidra-applegpu

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.disassemble.DisassemblerMessageListener;

public class DumpUnknown extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();

        Disassembler disasm = Disassembler.getDisassembler(currentProgram, monitor,
            new DisassemblerMessageListener() {
                @Override public void disassembleMessageReported(String msg) {}
            });

        // Build full address range from ALL blocks (not just executable)
        // GPU Mach-O __compute sections may not be marked executable by Ghidra's loader
        AddressSet fullRange = new AddressSet();
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.isRead()) {
                fullRange.add(block.getStart(), block.getEnd());
            }
        }

        // Disassemble from the start of EVERY memory block
        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isRead()) continue;
            Address start = block.getStart();
            if (listing.getInstructionAt(start) == null) {
                disasm.disassemble(start, fullRange, true);
            }
        }

        // Also try from function entry points
        FunctionIterator funcIter = listing.getFunctions(true);
        while (funcIter.hasNext()) {
            Function func = funcIter.next();
            Address entry = func.getEntryPoint();
            if (listing.getInstructionAt(entry) == null) {
                disasm.disassemble(entry, fullRange, true);
            }
        }

        // Count results
        int total = 0, unknown = 0, decoded = 0;
        int totalBytes = 0, decodedBytes = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            Instruction instr = iter.next();
            total++;
            int len = instr.getLength();
            totalBytes += len;
            if ("UNKNOWN".equals(instr.getMnemonicString())) {
                unknown++;
            } else {
                decoded++;
                decodedBytes += len;
            }
        }

        double coverage = total > 0 ? 100.0 * decoded / total : 0.0;

        long totalMemSize = 0;
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.isRead()) totalMemSize += block.getSize();
        }
        double byteCov = totalMemSize > 0 ? 100.0 * totalBytes / totalMemSize : 0.0;
        double decodedByteCov = totalMemSize > 0 ? 100.0 * decodedBytes / totalMemSize : 0.0;

        println(String.format("DECODE_COVERAGE: total=%d decoded=%d unknown=%d coverage=%.1f%% bytes=%d/%d byte_cov=%.1f%% decoded_byte_cov=%.1f%%",
            total, decoded, unknown, coverage, totalBytes, totalMemSize, byteCov, decodedByteCov));

        // Show unknown opcode distribution
        if (unknown > 0) {
            java.util.Map<Integer, Integer> unkOps = new java.util.TreeMap<>();
            iter = listing.getInstructions(true);
            while (iter.hasNext()) {
                Instruction instr = iter.next();
                if ("UNKNOWN".equals(instr.getMnemonicString())) {
                    try {
                        byte[] b = new byte[2];
                        memory.getBytes(instr.getAddress(), b);
                        int opc = b[0] & 0xFF;
                        int word = (b[0] & 0xFF) | ((b[1] & 0xFF) << 8);
                        println(String.format("  UNKNOWN @ 0x%s: opc=0x%02X word=0x%04X",
                            instr.getAddress(), opc, word));
                        unkOps.merge(opc, 1, Integer::sum);
                    } catch (Exception e) {}
                }
            }
        }
    }
}
