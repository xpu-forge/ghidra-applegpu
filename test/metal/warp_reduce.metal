#include <metal_stdlib>
using namespace metal;

// SIMD (warp) reduction using simd_shuffle_down
kernel void warp_reduce(device const float* input [[buffer(0)]],
                        device float* output [[buffer(1)]],
                        uint tid [[thread_index_in_threadgroup]],
                        uint gid [[thread_position_in_grid]],
                        uint simdIdx [[simdgroup_index_in_threadgroup]],
                        uint simdLane [[thread_index_in_simdgroup]]) {
    float val = input[gid];

    // SIMD (warp-level) reduction
    val += simd_shuffle_down(val, 16);
    val += simd_shuffle_down(val, 8);
    val += simd_shuffle_down(val, 4);
    val += simd_shuffle_down(val, 2);
    val += simd_shuffle_down(val, 1);

    if (simdLane == 0) {
        output[gid / 32] = val;
    }
}
