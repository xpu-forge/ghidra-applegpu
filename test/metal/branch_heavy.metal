#include <metal_stdlib>
using namespace metal;

// Branch-heavy kernel for testing divergent control flow disassembly
kernel void branch_heavy(device const float* input [[buffer(0)]],
                         device float* output [[buffer(1)]],
                         constant float& threshold [[buffer(2)]],
                         uint id [[thread_position_in_grid]]) {
    float val = input[id];
    float result;

    if (val > threshold) {
        if (val > threshold * 2.0) {
            result = val * val;
        } else {
            result = val * 0.5;
        }
    } else if (val < -threshold) {
        result = -val;
    } else {
        result = 0.0;
    }

    // Nested conditionals for exec mask stress test
    if (result > 0.0) {
        result = sqrt(result);
    }

    output[id] = result;
}
