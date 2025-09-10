#include <metal_stdlib>
using namespace metal;

// Hillis-Steele inclusive prefix sum (scan)
kernel void scan_prefix(device float* data [[buffer(0)]],
                        threadgroup float* temp [[threadgroup(0)]],
                        uint tid [[thread_index_in_threadgroup]],
                        uint gid [[thread_position_in_grid]],
                        uint blockDim [[threads_per_threadgroup]]) {
    temp[tid] = data[gid];
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint stride = 1; stride < blockDim; stride *= 2) {
        float val = 0.0;
        if (tid >= stride) {
            val = temp[tid - stride];
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
        temp[tid] += val;
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    data[gid] = temp[tid];
}
