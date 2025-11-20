// Ghidra script: Measure true decode coverage on executable sections only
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

        // Only disassemble from EXECUTABLE blocks (not metadata sections)
        AddressSet execRange = new AddressSet();
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.isExecute()) {
                execRange.add(block.getStart(), block.getEnd());
                disasm.disassemble(block.getStart(), execRange, true);
            }
        }

        // Also from function entry points
        FunctionIterator funcIter = listing.getFunctions(true);
        while (funcIter.hasNext()) {
            Address entry = funcIter.next().getEntryPoint();
            if (listing.getInstructionAt(entry) == null)
                disasm.disassemble(entry, execRange, true);
        }

        // Count — only within executable sections
        int total = 0, unknown = 0, decoded = 0;
        int totalBytes = 0, decodedBytes = 0;

        InstructionIterator iter = listing.getInstructions(execRange, true);
        while (iter.hasNext()) {
            Instruction instr = iter.next();
            total++;
            totalBytes += instr.getLength();
            if ("UNKNOWN".equals(instr.getMnemonicString())) {
                unknown++;
            } else {
                decoded++;
                decodedBytes += instr.getLength();
            }
        }

        long execSize = 0;
        for (MemoryBlock block : memory.getBlocks())
            if (block.isExecute()) execSize += block.getSize();

        double coverage = total > 0 ? 100.0 * decoded / total : 0.0;
        double byteCov = execSize > 0 ? 100.0 * totalBytes / execSize : 0.0;

        println(String.format("DECODE_COVERAGE: total=%d decoded=%d unknown=%d coverage=%.1f%% bytes=%d/%d byte_cov=%.1f%%",
            total, decoded, unknown, coverage, totalBytes, execSize, byteCov));

        if (unknown > 0) {
            iter = listing.getInstructions(execRange, true);
            while (iter.hasNext()) {
                Instruction instr = iter.next();
                if ("UNKNOWN".equals(instr.getMnemonicString())) {
                    try {
                        byte[] b = new byte[Math.min(8, (int)(execRange.getMaxAddress().getOffset() - instr.getAddress().getOffset() + 1))];
                        memory.getBytes(instr.getAddress(), b);
                        StringBuilder hex = new StringBuilder();
                        for (byte bb : b) hex.append(String.format("%02x", bb & 0xFF));
                        println(String.format("  UNKNOWN @ 0x%s: %s", instr.getAddress(), hex));
                    } catch (Exception e) {}
                }
            }
        }
    }
}
