#include <metal_stdlib>
using namespace metal;

// Tiled matrix multiplication using threadgroup shared memory
// C = A * B, with TILE_SIZE x TILE_SIZE tiles
constant int TILE_SIZE = 16;

kernel void tiled_matmul(device const float* A [[buffer(0)]],
                         device const float* B [[buffer(1)]],
                         device float* C [[buffer(2)]],
                         constant uint& M [[buffer(3)]],
                         constant uint& N [[buffer(4)]],
                         constant uint& K [[buffer(5)]],
                         threadgroup float* tileA [[threadgroup(0)]],
                         threadgroup float* tileB [[threadgroup(1)]],
                         uint2 tid [[thread_position_in_threadgroup]],
                         uint2 gid [[thread_position_in_grid]]) {
    uint row = gid.y;
    uint col = gid.x;
    float sum = 0.0;

    for (uint t = 0; t < (K + TILE_SIZE - 1) / TILE_SIZE; t++) {
        uint tileCol = t * TILE_SIZE + tid.x;
        uint tileRow = t * TILE_SIZE + tid.y;

        tileA[tid.y * TILE_SIZE + tid.x] = (row < M && tileCol < K) ? A[row * K + tileCol] : 0.0;
        tileB[tid.y * TILE_SIZE + tid.x] = (tileRow < K && col < N) ? B[tileRow * N + col] : 0.0;

        threadgroup_barrier(mem_flags::mem_threadgroup);

        for (uint k = 0; k < TILE_SIZE; k++) {
            sum += tileA[tid.y * TILE_SIZE + k] * tileB[k * TILE_SIZE + tid.x];
        }

        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    if (row < M && col < N) {
        C[row * N + col] = sum;
    }
}
