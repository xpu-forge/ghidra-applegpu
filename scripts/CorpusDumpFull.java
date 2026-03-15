// Operand-level corpus dump for the AppleGPU grammars (Ghidra headless postScript).
//
// Lays every corpus case's bytes at a fresh, generously spaced address (padded
// with Mesa's 0xCAFEBABE filler so a decoder that leans on zeroed upper bits is
// caught), disassembles the leading instruction, and prints the FULL rendered
// text plus the byte length the grammar actually consumed.
//
// Length matters as much as text: a constructor can print the right mnemonic
// while eating the wrong number of bytes, which desynchronises everything after
// it in a real code stream. A mnemonic-only gate cannot see that.
//
// Output (stdout), one line per case:
//   CASE <i> <hex> <expected_len> <actual_len> <rendered text>
//
//@category AppleGPU
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

import java.io.BufferedReader;
import java.io.FileReader;
import java.util.ArrayList;
import java.util.List;

public class CorpusDumpFull extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("DUMP_ERROR no corpus path");
            return;
        }

        List<int[]> caseBytes = new ArrayList<>();
        List<String> hexes = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(args[0]))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.replace("\r", "").trim();
                if (line.isEmpty()) continue;
                int sp = line.indexOf(' ');
                String hex = (sp < 0) ? line : line.substring(0, sp);
                int n = hex.length() / 2;
                int[] b = new int[n];
                for (int i = 0; i < n; i++) {
                    b[i] = Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
                }
                caseBytes.add(b);
                hexes.add(hex);
            }
        }

        Memory mem = currentProgram.getMemory();
        long base = 0x100000L;
        long stride = 0x40L;
        long size = stride * (caseBytes.size() + 4);
        Address start = currentProgram.getAddressFactory()
                .getDefaultAddressSpace().getAddress(base);

        int txid = currentProgram.startTransaction("corpus-dump");
        boolean commit = false;
        try {
            MemoryBlock blk = mem.createInitializedBlock(
                    "corpus", start, size, (byte) 0, monitor, false);
            blk.setExecute(true);

            int[] pad = {0xCA, 0xFE, 0xBA, 0xBE};
            for (int i = 0; i < caseBytes.size(); i++) {
                int[] b = caseBytes.get(i);
                Address at = start.add(stride * i);
                for (int k = 0; k < stride; k++) {
                    int v = (k < b.length) ? b[k] : pad[(k - b.length) & 3];
                    mem.setByte(at.add(k), (byte) v);
                }
            }

            for (int i = 0; i < caseBytes.size(); i++) {
                Address at = start.add(stride * i);
                String text = "<no-decode>";
                int alen = 0;
                try {
                    clearListing(at, at.add(stride - 1));
                    disassemble(at);
                    Instruction insn = getInstructionAt(at);
                    if (insn != null) {
                        text = insn.toString();
                        alen = insn.getLength();
                    }
                } catch (Exception e) {
                    text = "<exception>";
                }
                println("CASE " + i + " " + hexes.get(i) + " "
                        + caseBytes.get(i).length + " " + alen + " " + text);
            }
            commit = true;
        } finally {
            currentProgram.endTransaction(txid, commit);
        }
        println("DUMP_DONE " + caseBytes.size());
    }
}
