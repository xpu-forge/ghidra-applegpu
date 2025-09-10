#include <metal_stdlib>
using namespace metal;

// Simple 2D convolution with 3x3 kernel
kernel void conv2d(device const float* input [[buffer(0)]],
                   device float* output [[buffer(1)]],
                   constant float* kernel_weights [[buffer(2)]],
                   constant uint& width [[buffer(3)]],
                   constant uint& height [[buffer(4)]],
                   uint2 gid [[thread_position_in_grid]]) {
    if (gid.x >= width || gid.y >= height) return;

    float sum = 0.0;
    for (int ky = -1; ky <= 1; ky++) {
        for (int kx = -1; kx <= 1; kx++) {
            int ix = (int)gid.x + kx;
            int iy = (int)gid.y + ky;
            if (ix >= 0 && ix < (int)width && iy >= 0 && iy < (int)height) {
                float pixel = input[iy * width + ix];
                float weight = kernel_weights[(ky + 1) * 3 + (kx + 1)];
                sum += pixel * weight;
            }
        }
    }
    output[gid.y * width + gid.x] = sum;
}
