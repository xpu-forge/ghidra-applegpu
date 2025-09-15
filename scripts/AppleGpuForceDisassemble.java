// Ghidra analysis script: Force-disassemble Apple GPU code
//
// GPU shaders have divergent control flow that the linear disassembler
// misses. This script force-disassembles at all 2-byte aligned
// boundaries in executable memory blocks.
//
// @category AppleGPU
// @author ghidra-applegpu

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.disassemble.DisassemblerMessageListener;

public class AppleGpuForceDisassemble extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();

        Disassembler disasm = Disassembler.getDisassembler(currentProgram, monitor,
            new DisassemblerMessageListener() {
                @Override
                public void disassemblerMessageReported(String msg) {
                    // Suppress noise
                }
            });

        int discovered = 0;

        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isExecute()) continue;

            Address addr = block.getStart();
            Address end = block.getEnd();

            while (addr.compareTo(end) < 0) {
                monitor.checkCancelled();

                if ((addr.getOffset() & 1) == 0 &&
                    listing.getInstructionAt(addr) == null &&
                    listing.getDataAt(addr) == null) {

                    AddressSet set = new AddressSet(addr);
                    disasm.disassemble(addr, set, true);

                    if (listing.getInstructionAt(addr) != null) {
                        discovered++;
                    }
                }

                try {
                    addr = addr.add(2);
                } catch (AddressOutOfBoundsException e) {
                    break;
                }
            }
        }

        println(String.format("Force-disassembled %d new instruction locations", discovered));
    }
}
