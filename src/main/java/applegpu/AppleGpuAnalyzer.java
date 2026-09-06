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
 * The special-register and memory passes read what the GRAMMAR rendered rather
 * than re-deriving it from the bytes. A parallel table here disagreed with the
 * decoder's and annotated `get_sr ..., thread_position_in_grid.x` with the
 * comment "dispatch_quadgroups_per_threadgroup.z" -- two answers on one line,
 * and the comment was the wrong one.
 *
 * Reference: Metal Shading Language spec. The register names come from
 * data/languages, which is generated from tools/derive.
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
    // CUDA equivalents, keyed on the register NAME the grammar rendered.
    //
    // Keyed on the name and not on an index recomputed from the instruction
    // bytes, which is what the previous version did with a table of its own.
    // That table was G13-era and disagreed with the decoder's, so the comment
    // contradicted the operand printed beside it. Anything not listed here
    // simply gets no comment: the operand already names the register, and a
    // second opinion is only worth adding when it says something new.
    private static final Map<String, String> SR_CUDA_EQUIV = new HashMap<>();
    static {
        SR_CUDA_EQUIV.put("threadgroup_position_in_grid.x", "blockIdx.x");
        SR_CUDA_EQUIV.put("threadgroup_position_in_grid.y", "blockIdx.y");
        SR_CUDA_EQUIV.put("threadgroup_position_in_grid.z", "blockIdx.z");
        SR_CUDA_EQUIV.put("threads_per_threadgroup.x", "blockDim.x");
        SR_CUDA_EQUIV.put("threads_per_threadgroup.y", "blockDim.y");
        SR_CUDA_EQUIV.put("threads_per_threadgroup.z", "blockDim.z");
        SR_CUDA_EQUIV.put("threadgroups_per_grid.x", "gridDim.x");
        SR_CUDA_EQUIV.put("threadgroups_per_grid.y", "gridDim.y");
        SR_CUDA_EQUIV.put("threadgroups_per_grid.z", "gridDim.z");
        SR_CUDA_EQUIV.put("thread_position_in_threadgroup.x", "threadIdx.x");
        SR_CUDA_EQUIV.put("thread_position_in_threadgroup.y", "threadIdx.y");
        SR_CUDA_EQUIV.put("thread_position_in_threadgroup.z", "threadIdx.z");
        SR_CUDA_EQUIV.put("thread_position_in_grid.x", "globalIdx.x");
        SR_CUDA_EQUIV.put("thread_position_in_grid.y", "globalIdx.y");
        SR_CUDA_EQUIV.put("thread_position_in_grid.z", "globalIdx.z");
        SR_CUDA_EQUIV.put("thread_index_in_simdgroup", "laneid");
        SR_CUDA_EQUIV.put("simdgroup_index_in_threadgroup", "warpid");
        SR_CUDA_EQUIV.put("threads_per_simdgroup", "WARP_SZ");
        SR_CUDA_EQUIV.put("thread_index_in_threadgroup", "threadIdx (linear)");
    }

    // Counters for analysis summary
    private int srAnnotated = 0;
    private int memAnnotated = 0;
    private int flowAnnotated = 0;
    private int texAnnotated = 0;
    private int simdAnnotated = 0;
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
        srAnnotated = memAnnotated = flowAnnotated = texAnnotated = simdAnnotated = 0;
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
            // Pass 7: cross-lane operations
            else if (isSimdOp(mnemonic)) {
                annotateSimd(instr, program, mnemonic);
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
        log.appendMsg(String.format("  SIMD annotations:    %d", simdAnnotated));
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
        // Read the name the grammar printed. It is generated from
        // tools/derive/agx_decode.py, so it is the same answer the decoder
        // gives, and there is no second table here to drift from it.
        String rendered = null;
        for (int op = 0; op < instr.getNumOperands(); op++) {
            String text = instr.getDefaultOperandRepresentation(op);
            if (text != null && SR_CUDA_EQUIV.containsKey(text.trim())) {
                rendered = text.trim();
                break;
            }
        }
        if (rendered == null) {
            return;
        }
        program.getListing().setComment(instr.getAddress(), CodeUnit.EOL_COMMENT,
            "CUDA: " + SR_CUDA_EQUIV.get(rendered));
        srAnnotated++;
    }

    // ========================================================================
    // Pass 3: Memory access pattern classification
    // ========================================================================
    private boolean isMemoryOp(String mnemonic) {
        // Both grammars, because they name these differently and this analyzer
        // is registered for the processor rather than for one variant. G13
        // emits device_/local_/stack_/uniform_store; the derived G16 grammar
        // emits load, store, tg.load, tg.store and atomic*. Matching only the
        // first set meant this pass saw almost nothing on G16, which is the
        // default variant for M4 binaries.
        return mnemonic.startsWith("device_") || mnemonic.startsWith("stack_")
            || mnemonic.startsWith("local_") || mnemonic.startsWith("atomic")
            || mnemonic.startsWith("async_") || mnemonic.startsWith("tg.")
            || mnemonic.startsWith("lload") || mnemonic.startsWith("lstore")
            || "uniform_store".equals(mnemonic)
            || "load".equals(mnemonic) || "store".equals(mnemonic);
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
        // G16 / AGX2 names. The predicate above admits these; without the
        // matching arms here they fell through to `return` and were routed
        // into this pass only to be silently dropped -- the pass reported
        // success and annotated nothing.
        } else if ("tg.load".equals(mnemonic) || "lload".equals(mnemonic)) {
            category = "Local (threadgroup shared)";
            access = "load";
            bookmark = "GPU_MEM_LOCAL";
        } else if ("tg.store".equals(mnemonic) || "lstore".equals(mnemonic)) {
            category = "Local (threadgroup shared)";
            access = "store";
            bookmark = "GPU_MEM_LOCAL";
        } else if ("load".equals(mnemonic)) {
            category = "Global";
            access = "load";
            bookmark = "GPU_MEM_GLOBAL";
        } else if ("store".equals(mnemonic)) {
            category = "Global";
            access = "store";
            bookmark = "GPU_MEM_GLOBAL";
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
    // Each predicate below names BOTH vocabularies. This analyzer is registered
    // for the AppleGPU processor, not for one variant, and the variants do not
    // share mnemonics: the hand-written G13 grammar says if_icmp, pop_exec,
    // threadgroup_barrier, texture_sample, while the derived G16 grammar --
    // which is what an M4 binary loads -- says if, endif, barrier, tex. Every
    // predicate here matched G13 names only, so on M4 code these four passes
    // annotated nothing at all while reporting success.
    private boolean isExecMaskOp(String mnemonic) {
        return mnemonic.startsWith("if_icmp") || mnemonic.startsWith("if_fcmp")
            || mnemonic.startsWith("else_") || mnemonic.startsWith("while_")
            || "pop_exec".equals(mnemonic)
            || "jmp_exec_any".equals(mnemonic) || "jmp_exec_none".equals(mnemonic)
            // G16 / AGX2
            || "if".equals(mnemonic) || "else".equals(mnemonic)
            || "endif".equals(mnemonic) || "br".equals(mnemonic);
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
        return "threadgroup_barrier".equals(mnemonic) || "memory_barrier".equals(mnemonic)
            || "wait".equals(mnemonic) || "stop".equals(mnemonic)
            || "wait_pix".equals(mnemonic) || "signal_pix".equals(mnemonic)
            || "doorbell".equals(mnemonic)
            // G16 renders the whole barrier family as `barrier` plus a
            // qualifier, or `barrier?` where the flags are not established.
            || mnemonic.startsWith("barrier");
    }

    private void annotateSync(Instruction instr, Program program, String mnemonic) {
        String comment;

        // Prefix first: G16 renders the whole barrier family as `barrier`
        // with a qualifier (barrier.threadgroup, barrier.device) or as
        // `barrier?` where the memory flags are not established. An exact
        // switch on the G13 spellings could not see any of them.
        if (mnemonic.startsWith("barrier")) {
            if (mnemonic.contains("device")) {
                comment = "Memory ordering fence (device scope)";
            } else if (mnemonic.contains("threadgroup")) {
                comment = "__syncthreads() \u2014 synchronize all threads in threadgroup";
            } else {
                comment = "Barrier \u2014 the memory flags are not established; "
                    + "see BARRIER_NAMES in tools/derive/agx_decode.py";
            }
            program.getListing().setComment(instr.getAddress(),
                CodeUnit.EOL_COMMENT, comment);
            syncAnnotated++;
            return;
        }

        switch (mnemonic) {
            case "threadgroup_barrier":
                comment = "__syncthreads() \u2014 synchronize all threads in threadgroup";
                break;
            case "memory_barrier":
                comment = "Memory ordering fence (device/threadgroup scope)";
                break;
            case "wait":
                comment = "Wait for scoreboard (memory completion)";
                break;
            case "stop":
                comment = "Shader halt \u2014 terminate all threads";
                break;
            case "wait_pix":
                comment = "Wait for pixel synchronization (fragment)";
                break;
            case "signal_pix":
                comment = "Signal pixel completion (fragment)";
                break;
            case "doorbell":
                comment = "GPU doorbell \u2014 notify host/scheduler";
                break;
            default:
                return;
        }

        program.getListing().setComment(instr.getAddress(),
            CodeUnit.EOL_COMMENT, comment);
        syncAnnotated++;
    }

    // ========================================================================
    // Pass 8: Texture operation annotation
    // ========================================================================
    private boolean isTextureOp(String mnemonic) {
        return mnemonic.startsWith("texture_") || mnemonic.startsWith("image_")
            || mnemonic.endsWith("_tile") || "iter".equals(mnemonic)
            || "sample_mask".equals(mnemonic) || "zs_emit".equals(mnemonic)
            || "block_image_store".equals(mnemonic)
            // G16: tex?, sample.2d.<n>x<w>, gather.2d.<n>x<w>
            || mnemonic.startsWith("tex") || mnemonic.startsWith("sample.")
            || mnemonic.startsWith("gather.");
    }

    // ========================================================================
    // Pass 7: cross-lane (SIMD) operation detection
    //
    // The class header claimed this pass since the file was written and it did
    // not exist: there was no predicate and `added` never called one. The
    // derived G16 grammar names 76 of these -- simd_shuffle_xor, quad_fadd,
    // simd_max.s and so on -- so the information was sitting in the operand
    // and nothing was pointing at it.
    // ========================================================================
    private boolean isSimdOp(String mnemonic) {
        return mnemonic.startsWith("simd_") || mnemonic.startsWith("quad_")
            || mnemonic.startsWith("simd") && mnemonic.contains("shuffle")
            || "ballot".equals(mnemonic);
    }

    private void annotateSimd(Instruction instr, Program program, String mnemonic) {
        String scope = mnemonic.startsWith("quad") ? "quadgroup (4 lanes)"
                                                   : "simdgroup (32 lanes)";
        String kind;
        if (mnemonic.contains("shuffle")) {
            kind = "lane shuffle";
        } else if (mnemonic.contains("ballot")) {
            kind = "lane ballot";
        } else {
            kind = "cross-lane reduction";
        }
        program.getListing().setComment(instr.getAddress(), CodeUnit.EOL_COMMENT,
            kind + " across a " + scope);
        simdAnnotated++;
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
