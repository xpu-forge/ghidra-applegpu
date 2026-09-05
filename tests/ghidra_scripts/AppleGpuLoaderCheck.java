//Report what a user actually sees after importing a Metal Binary Archive.
//
// Exists because the loader had no coverage and was silently broken: it mapped
// the OUTER __TEXT,__compute of an archive, which is a nested Mach-O, so Ghidra
// disassembled the inner object's magic number and stopped. Every decode figure
// in this repository is measured on already-extracted bodies by
// scripts/validation/sweep_shaders.sh, which never goes through the loader, so
// nothing noticed. Run this after an import to see what a user sees.
//@category AppleGPU
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.MemoryBlock;

public class AppleGpuLoaderCheck extends GhidraScript {
    @Override
    public void run() throws Exception {
        Listing l = currentProgram.getListing();
        int insns = 0;
        for (Instruction i : l.getInstructions(true)) insns++;
        for (MemoryBlock b : currentProgram.getMemory().getBlocks())
            println(String.format("DUMPCHECK block %-14s %s size=%d exec=%b",
                b.getName(), b.getStart().toString(), b.getSize(), b.isExecute()));
        println("DUMPCHECK instructions=" + insns);
        println("DUMPCHECK functions=" + currentProgram.getFunctionManager().getFunctionCount());
        int n = 0;
        for (Instruction i : l.getInstructions(true)) {
            // The comment is printed beside the instruction on purpose: an
            // annotation that contradicts the operand it sits next to is the
            // failure this exists to make visible.
            String c = l.getComment(CodeUnit.EOL_COMMENT, i.getAddress());
            println("DUMPCHECK insn " + i.getAddress() + "  " + i.toString()
                + (c != null ? "   ; " + c : ""));
            if (++n >= 12) break;
        }
    }
}
