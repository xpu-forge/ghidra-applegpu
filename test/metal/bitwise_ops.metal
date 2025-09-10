#include <metal_stdlib>
using namespace metal;

// Bitwise operations kernel — exercises bitop, bfi, popcount, etc.
kernel void bitwise_ops(device const uint* input [[buffer(0)]],
                        device uint* output [[buffer(1)]],
                        uint id [[thread_position_in_grid]]) {
    uint a = input[id * 2];
    uint b = input[id * 2 + 1];

    uint and_result = a & b;
    uint or_result  = a | b;
    uint xor_result = a ^ b;
    uint not_result = ~a;
    uint shl_result = a << (b & 31u);
    uint shr_result = a >> (b & 31u);
    uint pop_result = popcount(a);
    uint clz_result = clz(a);
    uint rev_result = reverse_bits(a);

    // Bitfield extract and insert
    uint bfe_result = extract_bits(a, 8u, 16u);
    uint bfi_result = insert_bits(a, b, 0u, 8u);

    output[id] = and_result ^ or_result ^ xor_result ^ not_result ^
                 shl_result ^ shr_result ^ pop_result ^ clz_result ^
                 rev_result ^ bfe_result ^ bfi_result;
}
