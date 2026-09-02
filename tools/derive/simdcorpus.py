"""Cross-lane shader corpus. Each entry is one Metal expression; the harness
wraps it in a kernel whose body is meant to be a single native instruction."""

TYPES = ("float", "half", "int", "uint")


def reductions(ty):
    for scope in ("simd", "quad"):
        for op in ("sum", "product", "min", "max", "and", "or", "xor"):
            yield f"{scope}_{op}", f"{scope}_{op}(a[idx])"
        yield f"{scope}_prefix_exclusive_sum", f"{scope}_prefix_exclusive_sum(a[idx])"
        yield (
            f"{scope}_prefix_exclusive_product",
            f"{scope}_prefix_exclusive_product(a[idx])",
        )
        yield f"{scope}_prefix_inclusive_sum", f"{scope}_prefix_inclusive_sum(a[idx])"
        yield (
            f"{scope}_prefix_inclusive_product",
            f"{scope}_prefix_inclusive_product(a[idx])",
        )


def shuffles(ty):
    for k in (0, 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17, 24, 31):
        yield f"simd_shuffle_{k}", f"simd_shuffle(a[idx], {k}u)"
        yield f"simd_shuffle_xor_{k}", f"simd_shuffle_xor(a[idx], {k}u)"
        yield f"simd_broadcast_{k}", f"simd_broadcast(a[idx], {k}u)"
    for k in (0, 1, 2, 3):
        yield f"quad_shuffle_{k}", f"quad_shuffle(a[idx], {k}u)"
        yield f"quad_shuffle_xor_{k}", f"quad_shuffle_xor(a[idx], {k}u)"
        yield f"quad_broadcast_{k}", f"quad_broadcast(a[idx], {k}u)"
    yield "simd_shuffle_reg", "simd_shuffle(a[idx], (uint)b[idx])"
    yield "simd_shuffle_xor_reg", "simd_shuffle_xor(a[idx], (uint)b[idx])"
    yield "quad_shuffle_reg", "quad_shuffle(a[idx], (uint)b[idx])"
    yield "simd_broadcast_reg", "simd_broadcast(a[idx], (uint)b[idx])"


def all_shaders():
    for ty in TYPES:
        for lbl, e in reductions(ty):
            yield ty, lbl, e, 2
        for lbl, e in shuffles(ty):
            yield ty, lbl, e, 2


def kernel(ty, expr, nbuf=2):
    names = "abcdefgh"[:nbuf]
    params = ",\n                  ".join(
        f"const device {ty}* {n} [[buffer({k + 1})]]" for k, n in enumerate(names)
    )
    return f"""#include <metal_stdlib>
using namespace metal;
kernel void probe(device {ty}* out [[buffer(0)]],
                  {params},
                  uint idx [[thread_position_in_grid]]) {{
    out[idx] = {expr};
}}
"""
