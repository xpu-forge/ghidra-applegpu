#include <metal_stdlib>
using namespace metal;

// Matrix transpose using shared memory to coalesce writes
constant int BLOCK_SIZE = 16;

kernel void transpose(device const float* input [[buffer(0)]],
                      device float* output [[buffer(1)]],
                      constant uint& width [[buffer(2)]],
                      constant uint& height [[buffer(3)]],
                      threadgroup float* tile [[threadgroup(0)]],
                      uint2 tid [[thread_position_in_threadgroup]],
                      uint2 gid [[thread_position_in_grid]],
                      uint2 groupId [[threadgroup_position_in_grid]]) {
    uint xIn = groupId.x * BLOCK_SIZE + tid.x;
    uint yIn = groupId.y * BLOCK_SIZE + tid.y;

    if (xIn < width && yIn < height) {
        tile[tid.y * (BLOCK_SIZE + 1) + tid.x] = input[yIn * width + xIn];
    }

    threadgroup_barrier(mem_flags::mem_threadgroup);

    uint xOut = groupId.y * BLOCK_SIZE + tid.x;
    uint yOut = groupId.x * BLOCK_SIZE + tid.y;

    if (xOut < height && yOut < width) {
        output[yOut * height + xOut] = tile[tid.x * (BLOCK_SIZE + 1) + tid.y];
    }
}
