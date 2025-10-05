// Ghidra analysis script: Run all Apple GPU analysis passes
//
// Master script that runs all GPU-specific analysis in the correct order:
// 1. Force-disassemble divergent code paths
// 2. Annotate special registers
// 3. Annotate memory access patterns
// 4. Annotate divergence (exec mask operations)
// 5. Annotate texture/image operations
// 6. Print shader summary statistics
//
// @category AppleGPU
// @author ghidra-applegpu

import ghidra.app.script.GhidraScript;

public class AnalyzeGPU extends GhidraScript {

    @Override
    protected void run() throws Exception {
        println("=== Running all Apple GPU analysis passes ===");
        println();

        // Run sub-scripts in order
        println("[1/4] Force-disassembling divergent code paths...");
        runScript("AppleGpuForceDisassemble");
        println();

        println("[2/4] Annotating special registers...");
        runScript("AppleGpuAnnotateSR");
        println();

        println("[3/4] Analyzing memory access patterns...");
        runScript("AnalyzeMemoryPatterns");
        println();

        println("[4/4] Generating shader analysis report...");
        runScript("AppleGpuShaderInfo");
        println();

        println("=== All analysis passes complete ===");
    }
}
