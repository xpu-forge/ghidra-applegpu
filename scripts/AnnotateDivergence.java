// Ghidra analysis script: Apple GPU divergence analysis
//
// Tracks execution mask stack depth throughout the shader:
// - Marks DIVERGE points (if_icmp/if_fcmp push exec mask)
// - Marks RECONVERGE points (pop_exec restores mask)
// - Annotates max nesting depth per function
// - Identifies deeply nested divergent regions
// - Creates bookmarks for exec mask operations
//
// @category AppleGPU
// @author ghidra-applegpu

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.util.*;

public class AnnotateDivergence extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();

        // Per-function divergence tracking
        FunctionIterator funcIter = listing.getFunctions(true);
        int totalDivergent = 0;
        int totalReconverge = 0;
        int globalMaxDepth = 0;

        while (funcIter.hasNext()) {
            monitor.checkCancelled();
            Function func = funcIter.next();

            int depth = 0;
            int maxDepth = 0;
            int pushCount = 0;
            int popCount = 0;
            int elseCount = 0;
            int whileCount = 0;
            List<Address> deepPoints = new ArrayList<>();

            InstructionIterator instIter = listing.getInstructions(
                func.getBody(), true);

            while (instIter.hasNext()) {
                Instruction instr = instIter.next();
                String mnemonic = instr.getMnemonicString();
                Address addr = instr.getAddress();

                if (mnemonic.startsWith("if_icmp") || mnemonic.startsWith("if_fcmp")) {
                    depth++;
                    pushCount++;
                    maxDepth = Math.max(maxDepth, depth);

                    String indent = " ".repeat(Math.min(depth * 2, 20));
                    listing.setComment(addr, CodeUnit.PRE_COMMENT,
                        String.format("%s┌─ DIVERGE (depth=%d) %s",
                            indent, depth, mnemonic));

                    setBookmark(addr, "Divergence", "PUSH_EXEC",
                        String.format("depth=%d %s", depth, mnemonic));

                    if (depth >= 4) {
                        deepPoints.add(addr);
                    }
                }
                else if (mnemonic.startsWith("else_")) {
                    elseCount++;
                    String indent = " ".repeat(Math.min(depth * 2, 20));
                    listing.setComment(addr, CodeUnit.PRE_COMMENT,
                        String.format("%s├─ ELSE (depth=%d) %s",
                            indent, depth, mnemonic));
                }
                else if (mnemonic.startsWith("while_")) {
                    depth++;
                    whileCount++;
                    maxDepth = Math.max(maxDepth, depth);

                    String indent = " ".repeat(Math.min(depth * 2, 20));
                    listing.setComment(addr, CodeUnit.PRE_COMMENT,
                        String.format("%s┌─ WHILE (depth=%d) %s",
                            indent, depth, mnemonic));

                    setBookmark(addr, "Divergence", "WHILE_EXEC",
                        String.format("depth=%d %s", depth, mnemonic));
                }
                else if ("pop_exec".equals(mnemonic)) {
                    popCount++;
                    String indent = " ".repeat(Math.min(depth * 2, 20));
                    listing.setComment(addr, CodeUnit.PRE_COMMENT,
                        String.format("%s└─ RECONVERGE (depth=%d→%d)",
                            indent, depth, Math.max(0, depth - 1)));

                    setBookmark(addr, "Divergence", "POP_EXEC",
                        String.format("depth=%d→%d", depth, Math.max(0, depth - 1)));

                    depth = Math.max(0, depth - 1);
                }
                else if ("jmp_exec_any".equals(mnemonic)) {
                    listing.setComment(addr, CodeUnit.EOL_COMMENT,
                        "Branch if ANY thread active");
                }
                else if ("jmp_exec_none".equals(mnemonic)) {
                    listing.setComment(addr, CodeUnit.EOL_COMMENT,
                        "Branch if NO threads active (all diverged)");
                }
            }

            totalDivergent += pushCount;
            totalReconverge += popCount;
            globalMaxDepth = Math.max(globalMaxDepth, maxDepth);

            // Annotate function with divergence summary
            if (pushCount > 0) {
                String summary = String.format(
                    "Divergence: %d pushes, %d pops, %d else, %d while, max depth=%d",
                    pushCount, popCount, elseCount, whileCount, maxDepth);

                if (maxDepth >= 4) {
                    summary += "\n⚠ DEEPLY NESTED — potential performance issue";
                }

                // getComment takes (type, address), not (address, type). With
                // the arguments swapped this script did not compile at all
                // against Ghidra 12.1.3, and because Ghidra compiles every
                // script on the -scriptPath, it took the others down with it.
                String existing = listing.getComment(CodeUnit.PLATE_COMMENT,
                    func.getEntryPoint());
                if (existing != null) {
                    listing.setComment(func.getEntryPoint(),
                        CodeUnit.PLATE_COMMENT, existing + "\n" + summary);
                } else {
                    listing.setComment(func.getEntryPoint(),
                        CodeUnit.PLATE_COMMENT, summary);
                }
            }
        }

        println("╔══════════════════════════════════════════════════════════╗");
        println("║          Apple GPU Divergence Analysis                   ║");
        println("╚══════════════════════════════════════════════════════════╝");
        println();
        println(String.format("Total DIVERGE points:    %d", totalDivergent));
        println(String.format("Total RECONVERGE points: %d", totalReconverge));
        println(String.format("Max nesting depth:       %d", globalMaxDepth));

        if (totalDivergent != totalReconverge) {
            println(String.format("⚠ Unbalanced: %d pushes vs %d pops",
                totalDivergent, totalReconverge));
        }
    }

    private void setBookmark(Address addr, String category, String type, String comment) {
        try {
            currentProgram.getBookmarkManager().setBookmark(addr, category, type, comment);
        } catch (Exception e) { }
    }
}
