// Ghidra analysis script: Comprehensive Apple GPU shader analysis
//
// Reports shader statistics including:
// - Instruction count and opcode distribution by category
// - Register pressure estimation (max GPR/uniform/SR used)
// - Memory access pattern analysis (global/local/stack ratios)
// - Control flow complexity (exec mask depth, branch count)
// - Texture operation summary
// - SIMD utilization hints
//
// @category AppleGPU
// @author ghidra-applegpu

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.MemoryAccessException;
import java.util.*;

public class AppleGpuShaderInfo extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();

        // Opcode counters
        Map<String, Integer> mnemonicCounts = new TreeMap<>();
        int totalInstructions = 0;
        int aluOps = 0, floatOps = 0, memOps = 0, flowOps = 0, texOps = 0, syncOps = 0;

        // Memory pattern counters
        int globalLoads = 0, globalStores = 0;
        int localLoads = 0, localStores = 0;
        int stackLoads = 0, stackStores = 0;
        int atomics = 0;

        // Flow counters
        int execPushes = 0, execPops = 0;
        int branches = 0, calls = 0, stops = 0;
        int maxExecDepth = 0, curExecDepth = 0;

        // Register tracking
        Set<Integer> gprsUsed = new HashSet<>();
        Set<Integer> srsUsed = new HashSet<>();

        // Texture counters
        int texSamples = 0, texLoads = 0, imageWrites = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            monitor.checkCancelled();
            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            totalInstructions++;
            mnemonicCounts.merge(mnemonic, 1, Integer::sum);

            // Categorize
            if (mnemonic.startsWith("iadd") || mnemonic.startsWith("isub") ||
                mnemonic.startsWith("imad") || mnemonic.startsWith("imsub") ||
                mnemonic.startsWith("bfi") || mnemonic.startsWith("bitop") ||
                mnemonic.startsWith("convert") || mnemonic.startsWith("mov") ||
                mnemonic.startsWith("get_sr") || mnemonic.startsWith("bitrev") ||
                mnemonic.startsWith("popcount") || mnemonic.startsWith("ffs") ||
                mnemonic.startsWith("icmpsel")) {
                aluOps++;
            } else if (mnemonic.startsWith("fadd") || mnemonic.startsWith("fmul") ||
                       mnemonic.startsWith("ffma") || mnemonic.startsWith("funop") ||
                       mnemonic.startsWith("floor") || mnemonic.startsWith("ceil") ||
                       mnemonic.startsWith("trunc") || mnemonic.startsWith("round") ||
                       mnemonic.startsWith("rcp") || mnemonic.startsWith("rsqrt") ||
                       mnemonic.startsWith("sin") || mnemonic.startsWith("log2") ||
                       mnemonic.startsWith("exp2") || mnemonic.startsWith("dfd") ||
                       mnemonic.startsWith("hadd") || mnemonic.startsWith("hmul") ||
                       mnemonic.startsWith("hfma") || mnemonic.startsWith("fcmpsel") ||
                       mnemonic.startsWith("srsqrt")) {
                floatOps++;
            } else if (mnemonic.startsWith("device_load")) {
                memOps++; globalLoads++;
            } else if (mnemonic.startsWith("device_store")) {
                memOps++; globalStores++;
            } else if (mnemonic.startsWith("local_load")) {
                memOps++; localLoads++;
            } else if (mnemonic.startsWith("local_store")) {
                memOps++; localStores++;
            } else if (mnemonic.startsWith("stack_load")) {
                memOps++; stackLoads++;
            } else if (mnemonic.startsWith("stack_store")) {
                memOps++; stackStores++;
            } else if (mnemonic.startsWith("atomic") || mnemonic.startsWith("local_atomic")) {
                memOps++; atomics++;
            } else if (mnemonic.startsWith("uniform_store")) {
                memOps++;
            } else if (mnemonic.startsWith("if_icmp") || mnemonic.startsWith("if_fcmp")) {
                flowOps++; execPushes++; curExecDepth++;
                maxExecDepth = Math.max(maxExecDepth, curExecDepth);
            } else if (mnemonic.startsWith("else_")) {
                flowOps++;
            } else if (mnemonic.startsWith("while_")) {
                flowOps++; execPushes++; curExecDepth++;
                maxExecDepth = Math.max(maxExecDepth, curExecDepth);
            } else if ("pop_exec".equals(mnemonic)) {
                flowOps++; execPops++;
                curExecDepth = Math.max(0, curExecDepth - 1);
            } else if ("stop".equals(mnemonic)) {
                flowOps++; stops++;
            } else if (mnemonic.startsWith("jmp_") || "call".equals(mnemonic)) {
                flowOps++;
                if ("call".equals(mnemonic)) calls++;
                else branches++;
            } else if ("ret".equals(mnemonic)) {
                flowOps++;
            } else if ("texture_sample".equals(mnemonic)) {
                texOps++; texSamples++;
            } else if ("texture_load".equals(mnemonic)) {
                texOps++; texLoads++;
            } else if (mnemonic.startsWith("image_write") ||
                       "block_image_store".equals(mnemonic)) {
                texOps++; imageWrites++;
            } else if (mnemonic.endsWith("_tile") || "iter".equals(mnemonic) ||
                       "sample_mask".equals(mnemonic) || "zs_emit".equals(mnemonic)) {
                texOps++;
            } else if ("threadgroup_barrier".equals(mnemonic) ||
                       "memory_barrier".equals(mnemonic) || "wait".equals(mnemonic) ||
                       "nop".equals(mnemonic)) {
                syncOps++;
            }

            // Track register usage via get_sr
            if ("get_sr".equals(mnemonic)) {
                try {
                    byte[] bytes = new byte[4];
                    currentProgram.getMemory().getBytes(instr.getAddress(), bytes);
                    int srIdx = ((bytes[2] & 0xFF) | ((bytes[3] & 0xFF) << 8)) & 0x7F;
                    srsUsed.add(srIdx);
                } catch (MemoryAccessException e) { }
            }

            // Estimate GPR usage from destination register field (bits 10-14)
            try {
                byte[] bytes = new byte[2];
                currentProgram.getMemory().getBytes(instr.getAddress(), bytes);
                int dstReg = ((bytes[1] & 0xFF) >> 2) & 0x1F;
                gprsUsed.add(dstReg);
            } catch (MemoryAccessException e) { }
        }

        // Print report
        println("╔══════════════════════════════════════════════════════════╗");
        println("║          Apple GPU Shader Analysis Report               ║");
        println("╚══════════════════════════════════════════════════════════╝");
        println();

        // Instruction breakdown
        println(String.format("Total instructions: %d", totalInstructions));
        if (totalInstructions > 0) {
            println(String.format("  Integer ALU:      %5d  (%5.1f%%)", aluOps,
                100.0 * aluOps / totalInstructions));
            println(String.format("  Float ALU:        %5d  (%5.1f%%)", floatOps,
                100.0 * floatOps / totalInstructions));
            println(String.format("  Memory:           %5d  (%5.1f%%)", memOps,
                100.0 * memOps / totalInstructions));
            println(String.format("  Control flow:     %5d  (%5.1f%%)", flowOps,
                100.0 * flowOps / totalInstructions));
            println(String.format("  Texture/Image:    %5d  (%5.1f%%)", texOps,
                100.0 * texOps / totalInstructions));
            println(String.format("  Sync/Barrier:     %5d  (%5.1f%%)", syncOps,
                100.0 * syncOps / totalInstructions));
        }

        // Memory patterns
        println();
        println("Memory Access Patterns:");
        println(String.format("  Global:  %d loads, %d stores", globalLoads, globalStores));
        println(String.format("  Local:   %d loads, %d stores (threadgroup shared)", localLoads, localStores));
        println(String.format("  Stack:   %d loads, %d stores (per-thread private)", stackLoads, stackStores));
        println(String.format("  Atomic:  %d operations", atomics));

        // Control flow
        println();
        println("Control Flow:");
        println(String.format("  Exec mask pushes:  %d", execPushes));
        println(String.format("  Exec mask pops:    %d", execPops));
        println(String.format("  Max nesting depth: %d", maxExecDepth));
        println(String.format("  Branches:          %d", branches));
        println(String.format("  Calls:             %d", calls));
        println(String.format("  Stops:             %d", stops));

        // Texture
        if (texOps > 0) {
            println();
            println("Texture Operations:");
            println(String.format("  Samples:  %d", texSamples));
            println(String.format("  Loads:    %d", texLoads));
            println(String.format("  Writes:   %d", imageWrites));
        }

        // Register pressure
        println();
        println("Register Pressure:");
        println(String.format("  GPR registers observed: %d (max index: r%d)",
            gprsUsed.size(),
            gprsUsed.isEmpty() ? 0 : Collections.max(gprsUsed)));
        println(String.format("  Special registers read: %d", srsUsed.size()));
        if (!srsUsed.isEmpty()) {
            println(String.format("  SR indices: %s", srsUsed));
        }

        // Function summary
        println();
        FunctionIterator funcIter = listing.getFunctions(true);
        int funcCount = 0;
        while (funcIter.hasNext()) {
            Function func = funcIter.next();
            funcCount++;
            println(String.format("  Function: %-30s @ 0x%s",
                func.getName(), func.getEntryPoint()));
        }
        println(String.format("Total functions: %d", funcCount));

        // Opcode distribution
        println();
        println("Opcode Distribution:");
        for (Map.Entry<String, Integer> entry : mnemonicCounts.entrySet()) {
            println(String.format("  %-25s %5d  (%5.1f%%)",
                entry.getKey(), entry.getValue(),
                100.0 * entry.getValue() / totalInstructions));
        }
    }
}
