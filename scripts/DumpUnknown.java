// Ghidra script: Force-disassemble all code then count decoded vs UNKNOWN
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

        // Force-disassemble all executable memory at 2-byte boundaries
        Disassembler disasm = Disassembler.getDisassembler(currentProgram, monitor,
            new DisassemblerMessageListener() {
                @Override
                public void disassembleMessageReported(String msg) { }
            });

        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isExecute() && !block.isRead()) continue;

            Address addr = block.getStart();
            Address end = block.getEnd();

            while (addr.compareTo(end) < 0) {
                monitor.checkCancelled();

                if ((addr.getOffset() & 1) == 0 &&
                    listing.getInstructionAt(addr) == null) {
                    AddressSet set = new AddressSet(addr);
                    disasm.disassemble(addr, set, true);
                }

                try { addr = addr.add(2); }
                catch (AddressOutOfBoundsException e) { break; }
            }
        }

        // Count results
        int total = 0;
        int unknown = 0;
        int decoded = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            Instruction instr = iter.next();
            total++;
            if ("UNKNOWN".equals(instr.getMnemonicString())) {
                unknown++;
            } else {
                decoded++;
            }
        }

        double coverage = total > 0 ? 100.0 * decoded / total : 0.0;
        println(String.format("DECODE_COVERAGE: total=%d decoded=%d unknown=%d coverage=%.1f%%",
            total, decoded, unknown, coverage));
    }
}
