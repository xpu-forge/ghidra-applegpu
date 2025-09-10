#include <metal_stdlib>
using namespace metal;

// Atomic histogram — count occurrences of values in bins
kernel void atomic_histogram(device const uint* input [[buffer(0)]],
                             device atomic_uint* bins [[buffer(1)]],
                             constant uint& numBins [[buffer(2)]],
                             uint id [[thread_position_in_grid]]) {
    uint val = input[id];
    uint bin = val % numBins;
    atomic_fetch_add_explicit(&bins[bin], 1u, memory_order_relaxed);
}
