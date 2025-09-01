#include <metal_stdlib>
using namespace metal;

// Threadgroup (shared memory) reduction — sum
kernel void shared_reduce(device const float* input [[buffer(0)]],
                          device float* output [[buffer(1)]],
                          threadgroup float* sdata [[threadgroup(0)]],
                          uint tid [[thread_index_in_threadgroup]],
                          uint gid [[thread_position_in_grid]],
                          uint blockDim [[threads_per_threadgroup]]) {
    sdata[tid] = input[gid];
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint s = blockDim / 2; s > 0; s >>= 1) {
        if (tid < s) {
            sdata[tid] += sdata[tid + s];
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    if (tid == 0) {
        output[gid / blockDim] = sdata[0];
    }
}
