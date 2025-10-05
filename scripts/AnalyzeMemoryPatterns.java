// Ghidra analysis script: Apple GPU memory access pattern analysis
//
// Classifies all memory operations by type and access pattern:
// - Global (device) memory: loads, stores, coalescing hints
// - Local (threadgroup shared) memory: loads, stores
// - Stack (per-thread private) memory: loads, stores (register spills)
// - Atomic operations: type and scope
// - Texture operations: sample vs load vs write
//
// Creates bookmarks for each category and generates a summary report.
//
// @category AppleGPU
// @author ghidra-applegpu

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.util.*;

public class AnalyzeMemoryPatterns extends GhidraScript {

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();

        int globalLoads = 0, globalStores = 0;
        int localLoads = 0, localStores = 0;
        int stackLoads = 0, stackStores = 0;
        int atomicGlobal = 0, atomicLocal = 0;
        int texSamples = 0, texLoads = 0, texWrites = 0;
        int tileLoads = 0, tileStores = 0;
        int uniformStores = 0;

        List<Address> globalLoadAddrs = new ArrayList<>();
        List<Address> localLoadAddrs = new ArrayList<>();
        List<Address> atomicAddrs = new ArrayList<>();

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            monitor.checkCancelled();
            Instruction instr = iter.next();
            String mnemonic = instr.getMnemonicString();
            Address addr = instr.getAddress();

            if (mnemonic.startsWith("device_load")) {
                globalLoads++;
                globalLoadAddrs.add(addr);
                setBookmark(addr, "Memory", "GLOBAL_LOAD", "Global memory read");
            } else if (mnemonic.startsWith("device_store")) {
                globalStores++;
                setBookmark(addr, "Memory", "GLOBAL_STORE", "Global memory write");
            } else if (mnemonic.startsWith("local_load")) {
                localLoads++;
                localLoadAddrs.add(addr);
                setBookmark(addr, "Memory", "LOCAL_LOAD", "Threadgroup shared read");
            } else if (mnemonic.startsWith("local_store")) {
                localStores++;
                setBookmark(addr, "Memory", "LOCAL_STORE", "Threadgroup shared write");
            } else if (mnemonic.startsWith("stack_load")) {
                stackLoads++;
                setBookmark(addr, "Memory", "STACK_LOAD", "Private stack read (possible register spill)");
            } else if (mnemonic.startsWith("stack_store")) {
                stackStores++;
                setBookmark(addr, "Memory", "STACK_STORE", "Private stack write (possible register spill)");
            } else if ("atomic".equals(mnemonic)) {
                atomicGlobal++;
                atomicAddrs.add(addr);
                setBookmark(addr, "Memory", "ATOMIC_GLOBAL", "Global atomic operation");
            } else if ("local_atomic".equals(mnemonic)) {
                atomicLocal++;
                atomicAddrs.add(addr);
                setBookmark(addr, "Memory", "ATOMIC_LOCAL", "Local atomic operation");
            } else if ("texture_sample".equals(mnemonic)) {
                texSamples++;
                setBookmark(addr, "Memory", "TEX_SAMPLE", "Filtered texture sample");
            } else if ("texture_load".equals(mnemonic)) {
                texLoads++;
                setBookmark(addr, "Memory", "TEX_LOAD", "Unfiltered texel fetch");
            } else if ("image_write".equals(mnemonic) || "block_image_store".equals(mnemonic)) {
                texWrites++;
                setBookmark(addr, "Memory", "IMAGE_WRITE", "Image/UAV write");
            } else if ("ld_tile".equals(mnemonic)) {
                tileLoads++;
            } else if ("st_tile".equals(mnemonic)) {
                tileStores++;
            } else if ("uniform_store".equals(mnemonic)) {
                uniformStores++;
            }
        }

        // Report
        int totalMem = globalLoads + globalStores + localLoads + localStores +
                       stackLoads + stackStores + atomicGlobal + atomicLocal;
        int totalTex = texSamples + texLoads + texWrites + tileLoads + tileStores;

        println("╔══════════════════════════════════════════════════════════╗");
        println("║       Apple GPU Memory Access Pattern Analysis          ║");
        println("╚══════════════════════════════════════════════════════════╝");
        println();
        println(String.format("Total memory operations: %d", totalMem));
        println(String.format("Total texture operations: %d", totalTex));
        println();

        println("Global (device) memory:");
        println(String.format("  Loads:   %d", globalLoads));
        println(String.format("  Stores:  %d", globalStores));
        println(String.format("  Ratio:   %.1f:1 (read:write)",
            globalStores > 0 ? (double) globalLoads / globalStores : globalLoads));
        println();

        println("Local (threadgroup shared) memory:");
        println(String.format("  Loads:   %d", localLoads));
        println(String.format("  Stores:  %d", localStores));
        if (localLoads + localStores > 0) {
            println("  → Shader uses threadgroup shared memory (LDS-style)");
        }
        println();

        println("Stack (per-thread private) memory:");
        println(String.format("  Loads:   %d", stackLoads));
        println(String.format("  Stores:  %d", stackStores));
        if (stackLoads + stackStores > 10) {
            println("  ⚠ High stack usage — possible register pressure / spilling");
        }
        println();

        println("Atomic operations:");
        println(String.format("  Global:  %d", atomicGlobal));
        println(String.format("  Local:   %d", atomicLocal));
        println();

        if (totalTex > 0) {
            println("Texture/Image operations:");
            println(String.format("  Samples: %d (filtered read)", texSamples));
            println(String.format("  Loads:   %d (unfiltered fetch)", texLoads));
            println(String.format("  Writes:  %d (UAV/storage)", texWrites));
            println(String.format("  Tile:    %d loads, %d stores (fragment)", tileLoads, tileStores));
            println();
        }

        if (uniformStores > 0) {
            println(String.format("Uniform stores: %d (driver/runtime)", uniformStores));
        }
    }

    private void setBookmark(Address addr, String category, String type, String comment) {
        try {
            currentProgram.getBookmarkManager().setBookmark(addr, category, type, comment);
        } catch (Exception e) { }
    }
}
