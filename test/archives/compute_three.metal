#include <metal_stdlib>
using namespace metal;
kernel void k1(device float* out [[buffer(0)]],
    const device float* a [[buffer(1)]], const device float* b [[buffer(2)]],
    uint idx [[thread_position_in_grid]]) { out[idx] = a[idx] + b[idx]; }
kernel void k2(device float* out [[buffer(0)]],
    const device float* a [[buffer(1)]], const device float* b [[buffer(2)]],
    uint idx [[thread_position_in_grid]]) { out[idx] = a[idx] * b[idx]; }
kernel void k3(device int* out [[buffer(0)]],
    const device int* a [[buffer(1)]], const device int* b [[buffer(2)]],
    uint idx [[thread_position_in_grid]]) { out[idx] = a[idx] & b[idx]; }
