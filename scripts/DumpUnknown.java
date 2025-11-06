// Ghidra script: Measure true decode coverage using linear disassembly
//
// Instead of force-disassembling every 2-byte offset (which creates false
// UNKNOWN hits on mid-instruction operand bytes), this script:
// 1. Disassembles linearly from all entry points
// 2. Follows control flow branches
// 3. Only counts instructions at real instruction boundaries
// 4. Reports true decode coverage without mid-instruction noise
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

        // Disassemble from entry points (set by Mach-O loader from symbol table)
        // Using the full executable range as the restrict set, but starting from
        // known entry points — Ghidra's disassembler follows branches and
        // call targets automatically
        AddressSet executableRange = new AddressSet();
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.isExecute()) {
                executableRange.add(block.getStart(), block.getEnd());
            }
        }

        if (executableRange.isEmpty()) {
            // Fallback for raw binary imports: use all readable memory
            for (MemoryBlock block : memory.getBlocks()) {
                if (block.isRead()) {
                    executableRange.add(block.getStart(), block.getEnd());
                }
            }
        }

        // Disassemble from the start of each executable block
        // The disassembler will follow control flow (branches, calls)
        // and stop at invalid instructions or block boundaries
        for (MemoryBlock block : memory.getBlocks()) {
            if (!block.isExecute() && !block.isRead()) continue;
            Address start = block.getStart();
            disasm.disassemble(start, executableRange, true);
        }

        // Also try disassembling from any function entry points
        FunctionIterator funcIter = listing.getFunctions(true);
        while (funcIter.hasNext()) {
            Function func = funcIter.next();
            Address entry = func.getEntryPoint();
            if (listing.getInstructionAt(entry) == null) {
                disasm.disassemble(entry, executableRange, true);
            }
        }

        // Now count — only instructions placed by the linear disassembler
        // (no brute-force 2-byte scanning)
        int total = 0;
        int unknown = 0;
        int decoded = 0;
        int totalBytes = 0;
        int decodedBytes = 0;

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

        // Calculate byte coverage relative to executable section size
        long execSize = 0;
        for (MemoryBlock block : memory.getBlocks()) {
            if (block.isExecute()) {
                execSize += block.getSize();
            }
        }
        double byteCov = execSize > 0 ? 100.0 * decodedBytes / execSize : 0.0;

        println(String.format("DECODE_COVERAGE: total=%d decoded=%d unknown=%d coverage=%.1f%% decoded_bytes=%d/%d byte_cov=%.1f%%",
            total, decoded, unknown, coverage, decodedBytes, execSize, byteCov));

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
                        unkOps.merge(opc, 1, Integer::sum);
                    } catch (Exception e) {}
                }
            }
            for (java.util.Map.Entry<Integer, Integer> e : unkOps.entrySet()) {
                if (e.getValue() >= 2) {
                    println(String.format("  UNK_OPC 0x%02X: %d", e.getKey(), e.getValue()));
                }
            }
        }
    }
}
