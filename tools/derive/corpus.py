"""Shader corpus for measuring decode coverage.

The point of a corpus is to decide what to work on next from evidence rather
than from taste. Each entry is a Metal expression over buffers a, b, c, d of a
given scalar type; the harness compiles it, extracts native code and asks the
decoder to consume the whole stream. What fails, and how often, is the worklist.
"""

TYPES = ("float", "half", "int", "uint")

BINARY = ("+", "-", "*")
UNARY_F = ("fabs({0})", "-({0})", "-fabs({0})", "saturate({0})")
MATH_1 = ("floor", "ceil", "trunc", "rint", "sqrt", "rsqrt", "exp2", "log2",
          "fract", "sign")
MATH_2 = ("min", "max", "fmod", "step", "pow")
INT_1 = ("abs", "clz", "popcount")
INT_2 = ("min", "max")


def expressions(ty):
    """Yield (label, expr) for one scalar type."""
    a, b, c, d = ("a[idx]", "b[idx]", "c[idx]", "d[idx]")
    isint = ty in ("int", "uint")

    for op in BINARY:
        yield f"bin{op}", f"{a} {op} {b}"
        yield f"chain{op}", f"({a} {op} {b}) {op} {c}"
    for o1 in BINARY:
        for o2 in BINARY:
            yield f"pair{o1}{o2}", f"({a} {o1} {b}) {o2} ({c} {o1} {d})"

    if isint:
        yield "shl", f"{a} << ({b} & 7)"
        yield "shr", f"{a} >> ({b} & 7)"
        yield "and", f"{a} & {b}"
        yield "or", f"{a} | {b}"
        yield "xor", f"{a} ^ {b}"
        yield "div", f"{a} / ({b} | 1)"
        yield "mod", f"{a} % ({b} | 1)"
        for fn in INT_1:
            yield fn, f"{fn}({a})"
        for fn in INT_2:
            yield fn, f"{fn}({a}, {b})"
        yield "cmp_lt", f"({a} < {b}) ? {c} : {d}"
        yield "cmp_eq", f"({a} == {b}) ? {c} : {d}"
        yield "to_float", f"({ty})({a} + {b})"
    else:
        for m in UNARY_F:
            yield f"mod_{m[:4]}", f"{m.format(a)} + {b}"
            yield f"modmul_{m[:4]}", f"{m.format(a)} * {b}"
        for fn in MATH_1:
            yield fn, f"{fn}({a} + {b})"
            yield f"{fn}_chain", f"({a} * {b}) + {fn}({c} + {d})"
        for fn in MATH_2:
            yield fn, f"{fn}({a}, {b})"
        yield "fma", f"({a} * {b}) + {c}"
        yield "cmp_lt", f"({a} < {b}) ? {c} : {d}"
        yield "select", f"select({a}, {b}, {a} > {c})"
        yield "immediate", f"{a} * 2.0"
        yield "recip", f"1.0 / {a}"
        yield "from_int", f"{ty}(int({a}) + 1)"


def kernel(ty, expr, nbuf=4):
    names = "abcd"[:nbuf]
    params = ",\n                  ".join(
        f"const device {ty}* {n} [[buffer({k + 1})]]" for k, n in enumerate(names))
    return f'''#include <metal_stdlib>
using namespace metal;
kernel void probe(device {ty}* out [[buffer(0)]],
                  {params},
                  uint idx [[thread_position_in_grid]]) {{
    out[idx] = {expr};
}}
'''
