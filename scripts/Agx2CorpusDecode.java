// AGX2 corpus decode validator (Ghidra headless postScript).
//
// Decodes every line of the Mesa AGX2 oracle corpus with whatever AppleGPU
// language the imported program uses (drive with -processor AppleGPU:LE:32:G16
// or :G15) and reports the base-mnemonic match rate.
//
// Each corpus line is "<hex bytes>  <mnemonic ...>". We lay each case's bytes
// into the program at a fresh, generously spaced address (padded with extra
// bytes so trailing-byte matches behave like the Mesa test harness), disassemble
// the single leading instruction, and compare its mnemonic to the reference.
//
// Output (stdout):  AGX2_RESULT <ok> <total>
//                   AGX2_MISS <ref> <got>     (one per mismatch)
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

public class Agx2CorpusDecode extends GhidraScript {

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            println("AGX2_RESULT 0 0  (no corpus path arg)");
            return;
        }
        String corpusPath = args[0];

        List<int[]> caseBytes = new ArrayList<>();
        List<String> refMnem = new ArrayList<>();
        try (BufferedReader br = new BufferedReader(new FileReader(corpusPath))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.replace("\r", "");
                if (line.trim().isEmpty()) continue;
                int sp = line.indexOf(' ');
                String hex = (sp < 0) ? line : line.substring(0, sp);
                String rest = (sp < 0) ? "" : line.substring(sp).trim();
                String mn = rest.isEmpty() ? "" : rest.split("\\s+")[0];
                int n = hex.length() / 2;
                int[] b = new int[n];
                for (int i = 0; i < n; i++) {
                    b[i] = Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
                }
                caseBytes.add(b);
                refMnem.add(mn);
            }
        }

        // Build a scratch memory block big enough for every case, well spaced.
        Memory mem = currentProgram.getMemory();
        long base = 0x100000L;
        long stride = 0x20L; // 32 bytes per case; instructions are <= 12 bytes
        long size = stride * (caseBytes.size() + 4);

        Address start = currentProgram.getAddressFactory()
                .getDefaultAddressSpace().getAddress(base);

        int txid = currentProgram.startTransaction("agx2-corpus");
        boolean okCommit = false;
        int ok = 0, total = 0;
        try {
            MemoryBlock blk = mem.createInitializedBlock(
                    "agx2", start, size, (byte) 0, monitor, false);
            blk.setExecute(true);

            // Pad pattern Mesa uses to ensure no dependence on zero upper bits.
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
                total++;
                String got = null;
                try {
                    clearListing(at, at.add(stride - 1));
                    disassemble(at);
                    Instruction insn = getInstructionAt(at);
                    if (insn != null) {
                        got = insn.getMnemonicString();
                    }
                } catch (Exception e) {
                    got = null;
                }
                String ref = refMnem.get(i);
                if (got != null && got.equals(ref)) {
                    ok++;
                } else {
                    println("AGX2_MISS " + ref + " " + got);
                }
            }
            okCommit = true;
        } finally {
            currentProgram.endTransaction(txid, okCommit);
        }

        println("AGX2_RESULT " + ok + " " + total);
    }
}
