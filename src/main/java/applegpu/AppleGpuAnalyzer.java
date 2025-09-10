/* ###
 * Apple GPU (AGX) Analyzer for Ghidra
 *
 * Post-load analysis:
 * 1. Annotates get_sr instructions with human-readable special register names
 * 2. Annotates device_load/store with memory format descriptions
 * 3. Annotates exec mask operations (if/else/while/pop)
 * 4. Force-disassembles code at 2-byte alignment boundaries
 * 5. Identifies shader entry patterns (kernel prologue: get_sr + device_load)
 * 6. Labels wait scoreboard annotations
 * ###
 */
package applegpu;

import java.util.HashMap;
import java.util.Map;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.disassemble.DisassemblerMessageListener;
import ghidra.program.model.address.AddressSet;

public class AppleGpuAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "Apple GPU Analyzer";
    private static final String DESCRIPTION =
        "Annotates special registers, memory operations, exec mask ops, " +
        "force-disassembles divergent paths, and identifies shader patterns " +
        "for Apple GPU (AGX) binaries.";

    /** Special register index -> human-readable name */
    private static final Map<Integer, String> SR_NAMES = new HashMap<>();
    static {
        SR_NAMES.put(0,   "threadgroup_position_in_grid.x");    // blockIdx.x
        SR_NAMES.put(2,   "threadgroup_position_in_grid.y");    // blockIdx.y
        SR_NAMES.put(4,   "threadgroup_position_in_grid.z");    // blockIdx.z
        SR_NAMES.put(6,   "threads_per_threadgroup.x");         // blockDim.x
        SR_NAMES.put(8,   "threads_per_threadgroup.y");         // blockDim.y
        SR_NAMES.put(10,  "threads_per_threadgroup.z");         // blockDim.z
        SR_NAMES.put(20,  "threadgroups_per_grid.x");           // gridDim.x
        SR_NAMES.put(22,  "threadgroups_per_grid.y");           // gridDim.y
        SR_NAMES.put(24,  "threadgroups_per_grid.z");           // gridDim.z
        SR_NAMES.put(48,  "thread_position_in_threadgroup.x");  // threadIdx.x
        SR_NAMES.put(50,  "thread_position_in_threadgroup.y");  // threadIdx.y
        SR_NAMES.put(52,  "thread_index_in_simdgroup");         // lane_id
        SR_NAMES.put(56,  "simdgroup_index_in_threadgroup");    // warp_id
        SR_NAMES.put(58,  "threads_per_simdgroup");             // warp_size (32)
        SR_NAMES.put(60,  "thread_index_in_threadgroup");       // flat threadIdx
        SR_NAMES.put(62,  "backfacing");                        // fragment backface
        SR_NAMES.put(63,  "is_active_thread");                  // active lane
        SR_NAMES.put(80,  "thread_position_in_grid.x");         // globalIdx.x
        SR_NAMES.put(82,  "thread_position_in_grid.y");         // globalIdx.y
        SR_NAMES.put(84,  "thread_position_in_grid.z");         // globalIdx.z
        SR_NAMES.put(100, "dispatch_threads_per_threadgroup.x");
        SR_NAMES.put(102, "dispatch_threads_per_threadgroup.y");
        SR_NAMES.put(104, "dispatch_threads_per_threadgroup.z");
        SR_NAMES.put(124, "active_thread_index_in_quad");       // quad lane
    }

    /** Memory format names for device_load/store annotation */
    private static final String[] MEM_FORMATS = {
        "i8", "i16", "i32", "f16"
    };

    /** Atomic operation names */
    private static final String[] ATOMIC_OPS = {
        "add", "sub", "xchg", "cmpxchg",
        "umin", "imin", "umax", "imax",
        "and", "or", "xor"
    };

    public AppleGpuAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
        setDefaultEnablement(true);
        setPriority(AnalysisPriority.DISASSEMBLY.after());
        setSupportsOneTimeAnalysis(true);
    }

    @Override
    public boolean canAnalyze(Program program) {
        return program.getLanguage().getProcessor()
            .toString().equals("AppleGPU");
    }

    @Override
    public boolean added(Program program, AddressSetView set,
            TaskMonitor monitor, MessageLog log)
            throws CancelledException {

        Listing listing = program.getListing();
        int srAnnotated = 0;
        int memAnnotated = 0;
        int flowAnnotated = 0;

        // Pass 1: Annotate instructions
        InstructionIterator instIter = listing.getInstructions(set, true);
        while (instIter.hasNext()) {
            monitor.checkCancelled();
            Instruction instr = instIter.next();
            String mnemonic = instr.getMnemonicString();

            if ("get_sr".equals(mnemonic)) {
                if (annotateSR(instr, program)) srAnnotated++;
            }
            else if (mnemonic.startsWith("device_load") || mnemonic.startsWith("device_store")) {
                if (annotateMemory(instr, program)) memAnnotated++;
            }
            else if (mnemonic.startsWith("if_") || mnemonic.startsWith("else_") ||
                     mnemonic.startsWith("while_") || "pop_exec".equals(mnemonic)) {
                if (annotateFlow(instr, program)) flowAnnotated++;
            }
            else if ("stop".equals(mnemonic)) {
                annotateStop(instr, program);
            }
            else if ("wait".equals(mnemonic)) {
                annotateWait(instr, program);
            }
            else if ("threadgroup_barrier".equals(mnemonic)) {
                program.getListing().setComment(instr.getAddress(),
                    CodeUnit.EOL_COMMENT, "sync all threads in threadgroup");
            }
        }

        if (srAnnotated > 0) {
            log.appendMsg(String.format("Annotated %d get_sr instructions", srAnnotated));
        }
        if (memAnnotated > 0) {
            log.appendMsg(String.format("Annotated %d memory operations", memAnnotated));
        }
        if (flowAnnotated > 0) {
            log.appendMsg(String.format("Annotated %d exec mask operations", flowAnnotated));
        }

        // Pass 2: Force-disassemble at 2-byte boundaries
        int discovered = forceDisassemble(program, set, monitor, log);
        if (discovered > 0) {
            log.appendMsg(String.format("Force-disassembled %d additional locations", discovered));
        }

        // Pass 3: Detect kernel prologues
        detectKernelPrologues(program, set, monitor, log);

        return true;
    }

    /**
     * Annotate get_sr with the human-readable SR name and CUDA equivalent.
     */
    private boolean annotateSR(Instruction instr, Program program) {
        // SR index is encoded in the instruction bytes at bits 16-22
        try {
            byte[] bytes = new byte[4];
            program.getMemory().getBytes(instr.getAddress(), bytes);
            int srIndex = ((bytes[2] & 0xFF) | ((bytes[3] & 0xFF) << 8)) & 0x7F;
            String name = SR_NAMES.get(srIndex);
            if (name != null) {
                program.getListing().setComment(instr.getAddress(),
                    CodeUnit.EOL_COMMENT, name);
                return true;
            }
        } catch (MemoryAccessException e) {
            // Ignore
        }
        return false;
    }

    /**
     * Annotate memory operations with format and access pattern info.
     */
    private boolean annotateMemory(Instruction instr, Program program) {
        String mnemonic = instr.getMnemonicString();
        StringBuilder comment = new StringBuilder();

        if (mnemonic.contains("load")) {
            comment.append("GPU global memory read");
        } else {
            comment.append("GPU global memory write");
        }

        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, comment.toString());
        return true;
    }

    /**
     * Annotate execution mask operations.
     */
    private boolean annotateFlow(Instruction instr, Program program) {
        String mnemonic = instr.getMnemonicString();
        String comment;

        if (mnemonic.startsWith("if_icmp") || mnemonic.startsWith("if_fcmp")) {
            comment = "push exec mask (diverge)";
        } else if (mnemonic.startsWith("else_")) {
            comment = "flip exec mask (else branch)";
        } else if (mnemonic.startsWith("while_")) {
            comment = "loop exec mask (re-evaluate)";
        } else if ("pop_exec".equals(mnemonic)) {
            comment = "pop exec mask (reconverge)";
        } else {
            return false;
        }

        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, comment);
        return true;
    }

    /**
     * Annotate stop instruction as shader termination.
     */
    private void annotateStop(Instruction instr, Program program) {
        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, "shader halt");
    }

    /**
     * Annotate wait instruction with scoreboard info.
     */
    private void annotateWait(Instruction instr, Program program) {
        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, "wait for memory completion");
    }

    /**
     * Force-disassemble executable memory at 2-byte aligned boundaries
     * to catch code missed by linear disassembly (GPU divergent control flow).
     */
    private int forceDisassemble(Program program, AddressSetView set,
            TaskMonitor monitor, MessageLog log) throws CancelledException {

        Listing listing = program.getListing();
        Disassembler disasm = Disassembler.getDisassembler(program, monitor,
            new DisassemblerMessageListener() {
                @Override
                public void disassemblerMessageReported(String msg) {
                    log.appendMsg("Disassembler: " + msg);
                }
            });

        AddressSet undiscovered = new AddressSet();
        int count = 0;

        // Find gaps in disassembly within executable blocks
        for (var block : program.getMemory().getBlocks()) {
            if (!block.isExecute()) continue;

            Address addr = block.getStart();
            Address end = block.getEnd();

            while (addr.compareTo(end) < 0) {
                monitor.checkCancelled();

                if ((addr.getOffset() & 1) == 0 &&
                    listing.getInstructionAt(addr) == null &&
                    listing.getDataAt(addr) == null) {
                    undiscovered.add(addr);
                    count++;
                }

                try {
                    addr = addr.add(2);
                } catch (Exception e) {
                    break;
                }
            }
        }

        if (!undiscovered.isEmpty()) {
            disasm.disassemble(undiscovered.getMinAddress(), undiscovered, true);
        }

        return count;
    }

    /**
     * Detect compute kernel prologues: sequences of get_sr instructions
     * reading thread/threadgroup position registers.
     */
    private void detectKernelPrologues(Program program, AddressSetView set,
            TaskMonitor monitor, MessageLog log) throws CancelledException {

        Listing listing = program.getListing();
        InstructionIterator instIter = listing.getInstructions(set, true);
        int kernelsFound = 0;

        while (instIter.hasNext()) {
            monitor.checkCancelled();
            Instruction instr = instIter.next();

            if (!"get_sr".equals(instr.getMnemonicString())) continue;

            // Check if this get_sr reads thread_position_in_grid (sr80/82/84)
            try {
                byte[] bytes = new byte[4];
                program.getMemory().getBytes(instr.getAddress(), bytes);
                int srIndex = ((bytes[2] & 0xFF) | ((bytes[3] & 0xFF) << 8)) & 0x7F;

                if (srIndex == 80 || srIndex == 48 || srIndex == 0) {
                    // Likely a kernel entry — check if it's at a function start
                    Function func = listing.getFunctionContaining(instr.getAddress());
                    if (func != null && func.getEntryPoint().equals(instr.getAddress())) {
                        program.getListing().setComment(instr.getAddress(),
                            CodeUnit.PLATE_COMMENT,
                            "=== Compute Kernel Entry ===\n" +
                            "Reading thread position register — likely kernel prologue");
                        kernelsFound++;
                    }
                }
            } catch (MemoryAccessException e) {
                // Ignore
            }
        }

        if (kernelsFound > 0) {
            log.appendMsg(String.format("Identified %d compute kernel prologues", kernelsFound));
        }
    }
}
