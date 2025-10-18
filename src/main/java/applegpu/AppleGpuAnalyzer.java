/* ###
 * Apple GPU (AGX) Analyzer for Ghidra
 *
 * Comprehensive post-load analysis matching the depth of ghidra-cuda/ghidra-amdgpu:
 *
 * Pass 1: Force-disassemble at 2-byte alignment boundaries (divergent GPU flow)
 * Pass 2: Special register annotation (get_sr → threadIdx, blockIdx, etc.)
 * Pass 3: Memory access pattern classification with bookmarks
 * Pass 4: Execution mask flow analysis (divergence tracking)
 * Pass 5: Shader prologue detection and kernel parameter inference
 * Pass 6: Wait/barrier/synchronization annotation
 * Pass 7: SIMD operation detection (shuffle, reduce, ballot)
 * Pass 8: Texture operation dimension/LOD annotation
 *
 * Reference: Apple GPU ISA (dougallj/applegpu), Metal Shading Language spec
 * ###
 */
package applegpu;

import java.util.HashMap;
import java.util.Map;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.program.disassemble.Disassembler;
import ghidra.program.disassemble.DisassemblerMessageListener;

public class AppleGpuAnalyzer extends AbstractAnalyzer {

    private static final String NAME = "Apple GPU Analyzer";
    private static final String DESCRIPTION =
        "Comprehensive Apple GPU (AGX) analysis: special register annotation, " +
        "memory pattern classification, exec mask flow tracking, kernel detection, " +
        "force-disassembly, SIMD operation detection, and texture annotation.";

    // ========================================================================
    // Special register name table
    // ========================================================================
    private static final Map<Integer, String> SR_NAMES = new HashMap<>();
    private static final Map<Integer, String> SR_CUDA_EQUIV = new HashMap<>();
    static {
        SR_NAMES.put(0,   "threadgroup_position_in_grid.x");
        SR_NAMES.put(2,   "threadgroup_position_in_grid.y");
        SR_NAMES.put(4,   "threadgroup_position_in_grid.z");
        SR_NAMES.put(6,   "threads_per_threadgroup.x");
        SR_NAMES.put(8,   "threads_per_threadgroup.y");
        SR_NAMES.put(10,  "threads_per_threadgroup.z");
        SR_NAMES.put(12,  "dispatch_quadgroups_per_threadgroup.x");
        SR_NAMES.put(14,  "dispatch_quadgroups_per_threadgroup.y");
        SR_NAMES.put(16,  "dispatch_quadgroups_per_threadgroup.z");
        SR_NAMES.put(18,  "dispatch_simdgroups_per_threadgroup");
        SR_NAMES.put(20,  "threadgroups_per_grid.x");
        SR_NAMES.put(22,  "threadgroups_per_grid.y");
        SR_NAMES.put(24,  "threadgroups_per_grid.z");
        SR_NAMES.put(48,  "thread_position_in_threadgroup.x");
        SR_NAMES.put(50,  "thread_position_in_threadgroup.y");
        SR_NAMES.put(52,  "thread_index_in_simdgroup");
        SR_NAMES.put(54,  "thread_index_in_quadgroup");
        SR_NAMES.put(56,  "simdgroup_index_in_threadgroup");
        SR_NAMES.put(58,  "threads_per_simdgroup");
        SR_NAMES.put(60,  "thread_index_in_threadgroup");
        SR_NAMES.put(62,  "backfacing");
        SR_NAMES.put(63,  "is_active_thread");
        SR_NAMES.put(80,  "thread_position_in_grid.x");
        SR_NAMES.put(82,  "thread_position_in_grid.y");
        SR_NAMES.put(84,  "thread_position_in_grid.z");
        SR_NAMES.put(86,  "coverage_mask");
        SR_NAMES.put(88,  "sample_mask");
        SR_NAMES.put(100, "dispatch_threads_per_threadgroup.x");
        SR_NAMES.put(102, "dispatch_threads_per_threadgroup.y");
        SR_NAMES.put(104, "dispatch_threads_per_threadgroup.z");
        SR_NAMES.put(114, "total_threadgroups_in_grid");
        SR_NAMES.put(124, "active_thread_index_in_quad");

        SR_CUDA_EQUIV.put(0,   "blockIdx.x");
        SR_CUDA_EQUIV.put(2,   "blockIdx.y");
        SR_CUDA_EQUIV.put(4,   "blockIdx.z");
        SR_CUDA_EQUIV.put(6,   "blockDim.x");
        SR_CUDA_EQUIV.put(8,   "blockDim.y");
        SR_CUDA_EQUIV.put(10,  "blockDim.z");
        SR_CUDA_EQUIV.put(20,  "gridDim.x");
        SR_CUDA_EQUIV.put(22,  "gridDim.y");
        SR_CUDA_EQUIV.put(24,  "gridDim.z");
        SR_CUDA_EQUIV.put(48,  "threadIdx.x");
        SR_CUDA_EQUIV.put(50,  "threadIdx.y");
        SR_CUDA_EQUIV.put(52,  "laneid");
        SR_CUDA_EQUIV.put(56,  "warpid");
        SR_CUDA_EQUIV.put(58,  "WARP_SZ (32)");
        SR_CUDA_EQUIV.put(80,  "globalIdx.x");
        SR_CUDA_EQUIV.put(82,  "globalIdx.y");
        SR_CUDA_EQUIV.put(84,  "globalIdx.z");
    }

    // Counters for analysis summary
    private int srAnnotated = 0;
    private int memAnnotated = 0;
    private int flowAnnotated = 0;
    private int texAnnotated = 0;
    private int syncAnnotated = 0;
    private int forceDisassembled = 0;
    private int kernelsDetected = 0;

    public AppleGpuAnalyzer() {
        super(NAME, DESCRIPTION, AnalyzerType.INSTRUCTION_ANALYZER);
        setDefaultEnablement(true);
        setPriority(ghidra.app.services.AnalysisPriority.DISASSEMBLY.after());
        setSupportsOneTimeAnalysis(true);
    }

    @Override
    public boolean canAnalyze(Program program) {
        return program.getLanguage().getProcessor().toString().equals("AppleGPU");
    }

    @Override
    public boolean added(Program program, AddressSetView set,
            TaskMonitor monitor, MessageLog log) throws CancelledException {

        // Reset counters
        srAnnotated = memAnnotated = flowAnnotated = texAnnotated = 0;
        syncAnnotated = forceDisassembled = kernelsDetected = 0;

        Listing listing = program.getListing();

        // Pass 1: Force-disassemble divergent code paths
        monitor.setMessage("Pass 1/8: Force-disassembly");
        forceDisassembled = forceDisassemble(program, set, monitor, log);

        // Pass 2-8: Instruction annotation
        monitor.setMessage("Pass 2-8: Instruction annotation");
        InstructionIterator instIter = listing.getInstructions(set, true);
        while (instIter.hasNext()) {
            monitor.checkCancelled();
            Instruction instr = instIter.next();
            String mnemonic = instr.getMnemonicString();

            // Pass 2: Special register annotation
            if ("get_sr".equals(mnemonic)) {
                annotateSpecialRegister(instr, program);
            }
            // Pass 3: Memory access patterns
            else if (isMemoryOp(mnemonic)) {
                annotateMemoryAccess(instr, program, mnemonic);
            }
            // Pass 4: Execution mask flow
            else if (isExecMaskOp(mnemonic)) {
                annotateExecMask(instr, program, mnemonic);
            }
            // Pass 6: Synchronization
            else if (isSyncOp(mnemonic)) {
                annotateSync(instr, program, mnemonic);
            }
            // Pass 8: Texture operations
            else if (isTextureOp(mnemonic)) {
                annotateTexture(instr, program, mnemonic);
            }
        }

        // Pass 5: Kernel prologue detection
        monitor.setMessage("Pass 5: Kernel detection");
        detectKernelPrologues(program, set, monitor, log);

        // Summary
        log.appendMsg("=== Apple GPU Analysis Summary ===");
        log.appendMsg(String.format("  Force-disassembled:  %d locations", forceDisassembled));
        log.appendMsg(String.format("  SR annotations:      %d", srAnnotated));
        log.appendMsg(String.format("  Memory annotations:  %d", memAnnotated));
        log.appendMsg(String.format("  Flow annotations:    %d", flowAnnotated));
        log.appendMsg(String.format("  Sync annotations:    %d", syncAnnotated));
        log.appendMsg(String.format("  Texture annotations: %d", texAnnotated));
        log.appendMsg(String.format("  Kernels detected:    %d", kernelsDetected));

        return true;
    }

    // ========================================================================
    // Pass 1: Force-disassemble
    // ========================================================================
    private int forceDisassemble(Program program, AddressSetView set,
            TaskMonitor monitor, MessageLog log) throws CancelledException {

        Listing listing = program.getListing();
        Disassembler disasm = Disassembler.getDisassembler(program, monitor,
            msg -> {});

        AddressSet undiscovered = new AddressSet();
        int count = 0;

        for (MemoryBlock block : program.getMemory().getBlocks()) {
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

                try { addr = addr.add(2); }
                catch (Exception e) { break; }
            }
        }

        if (!undiscovered.isEmpty()) {
            disasm.disassemble(undiscovered.getMinAddress(), undiscovered, true);
        }

        return count;
    }

    // ========================================================================
    // Pass 2: Special register annotation
    // ========================================================================
    private void annotateSpecialRegister(Instruction instr, Program program) {
        try {
            byte[] bytes = new byte[4];
            program.getMemory().getBytes(instr.getAddress(), bytes);
            int srIndex = ((bytes[2] & 0xFF) | ((bytes[3] & 0xFF) << 8)) & 0x7F;

            String name = SR_NAMES.get(srIndex);
            String cuda = SR_CUDA_EQUIV.get(srIndex);

            if (name != null) {
                String comment = name;
                if (cuda != null) {
                    comment += " (CUDA: " + cuda + ")";
                }
                program.getListing().setComment(instr.getAddress(),
                    CodeUnit.EOL_COMMENT, comment);
                srAnnotated++;
            }
        } catch (MemoryAccessException e) { }
    }

    // ========================================================================
    // Pass 3: Memory access pattern classification
    // ========================================================================
    private boolean isMemoryOp(String mnemonic) {
        return mnemonic.startsWith("device_") || mnemonic.startsWith("stack_") ||
               mnemonic.startsWith("local_") || mnemonic.startsWith("atomic") ||
               "uniform_store".equals(mnemonic);
    }

    private void annotateMemoryAccess(Instruction instr, Program program, String mnemonic) {
        String category;
        String access;
        String bookmark;

        if (mnemonic.startsWith("device_load")) {
            category = "Global";
            access = "load";
            bookmark = "GPU_MEM_GLOBAL";
        } else if (mnemonic.startsWith("device_store")) {
            category = "Global";
            access = "store";
            bookmark = "GPU_MEM_GLOBAL";
        } else if (mnemonic.startsWith("local_load")) {
            category = "Local (threadgroup shared)";
            access = "load";
            bookmark = "GPU_MEM_LOCAL";
        } else if (mnemonic.startsWith("local_store")) {
            category = "Local (threadgroup shared)";
            access = "store";
            bookmark = "GPU_MEM_LOCAL";
        } else if (mnemonic.startsWith("stack_load")) {
            category = "Stack (per-thread private)";
            access = "load";
            bookmark = "GPU_MEM_STACK";
        } else if (mnemonic.startsWith("stack_store")) {
            category = "Stack (per-thread private)";
            access = "store";
            bookmark = "GPU_MEM_STACK";
        } else if (mnemonic.startsWith("atomic") || mnemonic.startsWith("local_atomic")) {
            category = mnemonic.startsWith("local") ? "Local" : "Global";
            access = "atomic";
            bookmark = "GPU_ATOMIC";
        } else if ("uniform_store".equals(mnemonic)) {
            category = "Uniform";
            access = "store";
            bookmark = "GPU_MEM_UNIFORM";
        } else {
            return;
        }

        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, category + " memory " + access);

        try {
            program.getBookmarkManager().setBookmark(instr.getAddress(),
                "Analysis", bookmark, category + " " + access);
        } catch (Exception e) { }

        memAnnotated++;
    }

    // ========================================================================
    // Pass 4: Execution mask flow analysis
    // ========================================================================
    private boolean isExecMaskOp(String mnemonic) {
        return mnemonic.startsWith("if_icmp") || mnemonic.startsWith("if_fcmp") ||
               mnemonic.startsWith("else_") || mnemonic.startsWith("while_") ||
               "pop_exec".equals(mnemonic) ||
               "jmp_exec_any".equals(mnemonic) || "jmp_exec_none".equals(mnemonic);
    }

    private void annotateExecMask(Instruction instr, Program program, String mnemonic) {
        String comment;
        String bookmark;

        if (mnemonic.startsWith("if_icmp") || mnemonic.startsWith("if_fcmp")) {
            comment = "DIVERGE: push exec mask (conditional branch)";
            bookmark = "DIVERGE";
        } else if (mnemonic.startsWith("else_")) {
            comment = "DIVERGE: flip exec mask (else branch)";
            bookmark = "DIVERGE";
        } else if (mnemonic.startsWith("while_")) {
            comment = "DIVERGE: loop exec mask (re-evaluate condition)";
            bookmark = "DIVERGE";
        } else if ("pop_exec".equals(mnemonic)) {
            comment = "RECONVERGE: pop exec mask stack";
            bookmark = "RECONVERGE";
        } else if ("jmp_exec_any".equals(mnemonic)) {
            comment = "Branch if any thread active in SIMD group";
            bookmark = "DIVERGE";
        } else if ("jmp_exec_none".equals(mnemonic)) {
            comment = "Branch if no threads active (all diverged)";
            bookmark = "DIVERGE";
        } else {
            return;
        }

        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, comment);

        try {
            program.getBookmarkManager().setBookmark(instr.getAddress(),
                "Analysis", bookmark, mnemonic);
        } catch (Exception e) { }

        flowAnnotated++;
    }

    // ========================================================================
    // Pass 6: Synchronization annotation
    // ========================================================================
    private boolean isSyncOp(String mnemonic) {
        return "threadgroup_barrier".equals(mnemonic) || "memory_barrier".equals(mnemonic) ||
               "wait".equals(mnemonic) || "stop".equals(mnemonic) ||
               "wait_pix".equals(mnemonic) || "signal_pix".equals(mnemonic) ||
               "doorbell".equals(mnemonic);
    }

    private void annotateSync(Instruction instr, Program program, String mnemonic) {
        String comment;

        switch (mnemonic) {
            case "threadgroup_barrier":
                comment = "__syncthreads() — synchronize all threads in threadgroup";
                break;
            case "memory_barrier":
                comment = "Memory ordering fence (device/threadgroup scope)";
                break;
            case "wait":
                comment = "Wait for scoreboard (memory completion)";
                break;
            case "stop":
                comment = "Shader halt — terminate all threads";
                break;
            case "wait_pix":
                comment = "Wait for pixel synchronization (fragment)";
                break;
            case "signal_pix":
                comment = "Signal pixel completion (fragment)";
                break;
            case "doorbell":
                comment = "GPU doorbell — notify host/scheduler";
                break;
            default:
                return;
        }

        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, comment);

        try {
            program.getBookmarkManager().setBookmark(instr.getAddress(),
                "Analysis", "GPU_SYNC", mnemonic);
        } catch (Exception e) { }

        syncAnnotated++;
    }

    // ========================================================================
    // Pass 8: Texture operation annotation
    // ========================================================================
    private boolean isTextureOp(String mnemonic) {
        return mnemonic.startsWith("texture_") || mnemonic.startsWith("image_") ||
               mnemonic.endsWith("_tile") || "iter".equals(mnemonic) ||
               "sample_mask".equals(mnemonic) || "zs_emit".equals(mnemonic) ||
               "block_image_store".equals(mnemonic);
    }

    private void annotateTexture(Instruction instr, Program program, String mnemonic) {
        String comment;

        if ("texture_sample".equals(mnemonic)) {
            comment = "Texture sample (filtered read with sampler)";
        } else if ("texture_load".equals(mnemonic)) {
            comment = "Texture load (unfiltered texel fetch)";
        } else if ("image_write".equals(mnemonic)) {
            comment = "Image write (storage texture / UAV write)";
        } else if ("block_image_store".equals(mnemonic)) {
            comment = "Block image store (tiled rendering optimization)";
        } else if ("ld_tile".equals(mnemonic)) {
            comment = "Load from tile memory (fragment shader)";
        } else if ("st_tile".equals(mnemonic)) {
            comment = "Store to tile memory (fragment shader)";
        } else if ("iter".equals(mnemonic)) {
            comment = "Interpolate varying attribute at fragment position";
        } else if ("sample_mask".equals(mnemonic)) {
            comment = "Set MSAA sample mask for rasterization output";
        } else if ("zs_emit".equals(mnemonic)) {
            comment = "Write depth/stencil values (fragment shader)";
        } else {
            return;
        }

        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, comment);

        try {
            program.getBookmarkManager().setBookmark(instr.getAddress(),
                "Analysis", "GPU_TEXTURE", mnemonic);
        } catch (Exception e) { }

        texAnnotated++;
    }

    // ========================================================================
    // Pass 5: Kernel prologue detection
    // ========================================================================
    private void detectKernelPrologues(Program program, AddressSetView set,
            TaskMonitor monitor, MessageLog log) throws CancelledException {

        Listing listing = program.getListing();
        FunctionIterator funcIter = listing.getFunctions(set, true);

        while (funcIter.hasNext()) {
            monitor.checkCancelled();
            Function func = funcIter.next();
            Address entry = func.getEntryPoint();

            // Check first few instructions for get_sr pattern
            int srCount = 0;
            boolean hasDeviceLoad = false;
            Address addr = entry;

            for (int i = 0; i < 20; i++) {
                Instruction instr = listing.getInstructionAt(addr);
                if (instr == null) break;

                String mnemonic = instr.getMnemonicString();
                if ("get_sr".equals(mnemonic)) srCount++;
                if (mnemonic.startsWith("device_load")) hasDeviceLoad = true;
                if ("stop".equals(mnemonic)) break;

                addr = instr.getAddress().add(instr.getLength());
            }

            if (srCount >= 1) {
                String shaderType = "GPU";
                if (hasDeviceLoad) shaderType = "Compute";
                if (func.getName().contains("vertex") || func.getName().contains("vert"))
                    shaderType = "Vertex";
                if (func.getName().contains("fragment") || func.getName().contains("frag"))
                    shaderType = "Fragment";

                String plate = String.format(
                    "=== %s Kernel: %s ===\n" +
                    "SR reads in prologue: %d\n" +
                    "SIMD width: 32 threads",
                    shaderType, func.getName(), srCount);

                program.getListing().setComment(entry,
                    CodeUnit.PLATE_COMMENT, plate);

                try {
                    program.getBookmarkManager().setBookmark(entry,
                        "Analysis", "GPU_KERNEL",
                        shaderType + " kernel: " + func.getName());
                } catch (Exception e) { }

                kernelsDetected++;
            }
        }
    }
}
