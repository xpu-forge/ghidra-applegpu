// Ghidra analysis script: Annotate all get_sr instructions
//
// Adds EOL comments with human-readable special register names
// (thread position, threadgroup size, etc.) to all get_sr instructions.
//
// @category AppleGPU
// @author ghidra-applegpu

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import java.util.*;

public class AppleGpuAnnotateSR extends GhidraScript {

    private static final Map<Integer, String> SR_NAMES = new HashMap<>();
    static {
        SR_NAMES.put(0,   "threadgroup_position_in_grid.x (blockIdx.x)");
        SR_NAMES.put(2,   "threadgroup_position_in_grid.y (blockIdx.y)");
        SR_NAMES.put(4,   "threadgroup_position_in_grid.z (blockIdx.z)");
        SR_NAMES.put(6,   "threads_per_threadgroup.x (blockDim.x)");
        SR_NAMES.put(8,   "threads_per_threadgroup.y (blockDim.y)");
        SR_NAMES.put(10,  "threads_per_threadgroup.z (blockDim.z)");
        SR_NAMES.put(20,  "threadgroups_per_grid.x (gridDim.x)");
        SR_NAMES.put(22,  "threadgroups_per_grid.y (gridDim.y)");
        SR_NAMES.put(24,  "threadgroups_per_grid.z (gridDim.z)");
        SR_NAMES.put(48,  "thread_position_in_threadgroup.x (threadIdx.x)");
        SR_NAMES.put(50,  "thread_position_in_threadgroup.y (threadIdx.y)");
        SR_NAMES.put(52,  "thread_index_in_simdgroup (lane_id)");
        SR_NAMES.put(56,  "simdgroup_index_in_threadgroup (warp_id)");
        SR_NAMES.put(58,  "threads_per_simdgroup (warp_size=32)");
        SR_NAMES.put(60,  "thread_index_in_threadgroup");
        SR_NAMES.put(62,  "backfacing");
        SR_NAMES.put(63,  "is_active_thread");
        SR_NAMES.put(80,  "thread_position_in_grid.x (globalIdx.x)");
        SR_NAMES.put(82,  "thread_position_in_grid.y (globalIdx.y)");
        SR_NAMES.put(84,  "thread_position_in_grid.z (globalIdx.z)");
        SR_NAMES.put(100, "dispatch_threads_per_threadgroup.x");
        SR_NAMES.put(102, "dispatch_threads_per_threadgroup.y");
        SR_NAMES.put(104, "dispatch_threads_per_threadgroup.z");
        SR_NAMES.put(124, "active_thread_index_in_quad");
    }

    @Override
    protected void run() throws Exception {
        Listing listing = currentProgram.getListing();
        int count = 0;

        InstructionIterator iter = listing.getInstructions(true);
        while (iter.hasNext()) {
            Instruction instr = iter.next();
            if (!"get_sr".equals(instr.getMnemonicString())) continue;

            try {
                byte[] bytes = new byte[4];
                currentProgram.getMemory().getBytes(instr.getAddress(), bytes);
                int srIndex = ((bytes[2] & 0xFF) | ((bytes[3] & 0xFF) << 8)) & 0x7F;

                String name = SR_NAMES.get(srIndex);
                if (name != null) {
                    listing.setComment(instr.getAddress(),
                        CodeUnit.EOL_COMMENT, name);
                    count++;
                } else {
                    listing.setComment(instr.getAddress(),
                        CodeUnit.EOL_COMMENT, String.format("sr%d (unknown)", srIndex));
                    count++;
                }
            } catch (MemoryAccessException e) {
                // Skip
            }
        }

        println(String.format("Annotated %d get_sr instructions", count));
    }
}
