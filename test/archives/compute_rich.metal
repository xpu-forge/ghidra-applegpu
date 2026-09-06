#include <metal_stdlib>
using namespace metal;
// Exercises every analyzer pass on the derived G16 grammar: global and
// threadgroup memory, a barrier, divergent control flow, and cross-lane ops.
kernel void k(device float* out [[buffer(0)]],
              const device float* a [[buffer(1)]],
              const device float* b [[buffer(2)]],
              uint idx [[thread_position_in_grid]],
              uint tid [[thread_position_in_threadgroup]]) {
    threadgroup float tmp[64];
    float v = a[idx];
    if (v > b[idx]) { v = v * b[idx]; } else { v = v + b[idx]; }
    tmp[tid] = v;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    v += tmp[(tid + 1) & 63] + simd_shuffle_down(v, 4) + simd_sum(v) + quad_max(v);
    out[idx] = v;
}
