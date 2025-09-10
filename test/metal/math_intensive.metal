#include <metal_stdlib>
using namespace metal;

// Math-intensive kernel exercising all funop variants
kernel void math_intensive(device const float* input [[buffer(0)]],
                           device float* output [[buffer(1)]],
                           uint id [[thread_position_in_grid]]) {
    float x = input[id];

    // Exercise all float unary operations
    float a = floor(x);
    float b = ceil(x);
    float c = trunc(x);
    float d = round(x);    // roundeven
    float e = 1.0 / x;     // rcp
    float f = rsqrt(x);
    float g = sin(x);
    float h = cos(x);
    float i = log2(x);
    float j = exp2(x);
    float k = sqrt(x);
    float l = fma(x, x, 1.0);  // ffma

    output[id] = a + b + c + d + e + f + g + h + i + j + k + l;
}
