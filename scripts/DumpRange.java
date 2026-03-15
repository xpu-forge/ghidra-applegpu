// Linear-sweep decode of an imported raw binary from a given offset.
//
// args: <start-offset-hex> [<end-offset-hex>]
// Output: one "INSN <offset> <hex> <text>" line per instruction, then a
// "SWEEP <decoded> <unknown> <bytes>" summary.
//
//@category AppleGPU
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;

public class DumpRange extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long start = Long.parseLong(args[0], 16);
        MemoryBlock blk = currentProgram.getMemory().getBlocks()[0];
        long end = (args.length > 1) ? Long.parseLong(args[1], 16)
                                     : blk.getEnd().getOffset() + 1;
        Address base = blk.getStart();
        int txid = currentProgram.startTransaction("sweep");
        int decoded = 0, unknown = 0;
        long p = start;
        try {
            clearListing(base.add(start), base.add(end - 1));
            while (p < end) {
                Address at = base.add(p);
                Instruction insn = null;
                try {
                    disassemble(at);
                    insn = getInstructionAt(at);
                } catch (Exception e) {
                    insn = null;
                }
                if (insn == null) {
                    println("INSN " + Long.toHexString(p) + " ?? <no-decode>");
                    unknown++;
                    p += 2;
                    continue;
                }
                StringBuilder hex = new StringBuilder();
                for (byte b : insn.getBytes()) hex.append(String.format("%02x", b));
                String t = insn.toString();
                println("INSN " + Long.toHexString(p) + " " + hex + " " + t);
                if (t.startsWith("UNKNOWN") || t.startsWith("??")) unknown++;
                else decoded++;
                p += insn.getLength();
            }
        } finally {
            currentProgram.endTransaction(txid, true);
        }
        println("SWEEP " + decoded + " " + unknown + " " + (end - start));
    }
}
