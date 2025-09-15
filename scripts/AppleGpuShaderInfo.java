// Ghidra analysis script: Print Apple GPU shader information
//
// Reports shader statistics: instruction count, opcode distribution,
// register usage, memory operations, and control flow structure.
//
// @category AppleGPU
// @author ghidra-applegpu

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.util.*;

public class AppleGpuShaderInfo extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        Map<String, Integer> mnemonicCounts = new TreeMap<>();
        int totalInstructions = 0;
        int flowOps = 0;
        int memOps = 0;
        int aluOps = 0;
        int texOps = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            totalInstructions++;

            mnemonicCounts.merge(mnemonic, 1, Integer::sum);

            // Categorize
            if (mnemonic.startsWith("if_") || mnemonic.startsWith("else_") ||
                mnemonic.startsWith("while_") || mnemonic.equals("pop_exec") ||
                mnemonic.equals("stop") || mnemonic.equals("ret") ||
                mnemonic.startsWith("jmp_") || mnemonic.equals("call")) {
                flowOps++;
            } else if (mnemonic.startsWith("device_") || mnemonic.startsWith("stack_") ||
                       mnemonic.startsWith("local_") || mnemonic.startsWith("atomic") ||
                       mnemonic.equals("uniform_store")) {
                memOps++;
            } else if (mnemonic.startsWith("texture_") || mnemonic.startsWith("image_") ||
                       mnemonic.endsWith("_tile") || mnemonic.equals("iter")) {
                texOps++;
            } else {
                aluOps++;
            }
        }

        println("=== Apple GPU Shader Analysis ===");
        println(String.format("Total instructions: %d", totalInstructions));
        println(String.format("  ALU:          %d (%.1f%%)", aluOps, 100.0 * aluOps / totalInstructions));
        println(String.format("  Memory:       %d (%.1f%%)", memOps, 100.0 * memOps / totalInstructions));
        println(String.format("  Texture:      %d (%.1f%%)", texOps, 100.0 * texOps / totalInstructions));
        println(String.format("  Control flow: %d (%.1f%%)", flowOps, 100.0 * flowOps / totalInstructions));
        println();
        println("Opcode distribution:");
        for (Map.Entry<String, Integer> entry : mnemonicCounts.entrySet()) {
            println(String.format("  %-25s %5d", entry.getKey(), entry.getValue()));
        }

        // Function summary
        FunctionIterator funcIter = listing.getFunctions(true);
        int funcCount = 0;
        while (funcIter.hasNext()) {
            Function func = funcIter.next();
            funcCount++;
            println(String.format("\nFunction: %s @ 0x%s",
                func.getName(), func.getEntryPoint()));
        }
        println(String.format("\nTotal functions: %d", funcCount));
    }
}
