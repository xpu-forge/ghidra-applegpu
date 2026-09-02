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

    # Extra shapes, added to give each instruction form more witnesses: the
    # operand solver needs several independent streams per form before an
    # encoding is determined rather than merely possible.
    for o1 in BINARY:
        for o2 in BINARY:
            for o3 in BINARY:
                yield f"tri{o1}{o2}{o3}", f"(({a} {o1} {b}) {o2} {c}) {o3} {d}"
                yield f"nest{o1}{o2}{o3}", f"({a} {o1} ({b} {o2} {c})) {o3} {d}"
    for o in BINARY:
        yield f"reuse{o}", f"({a} {o} {b}) {o} ({a} {o} {c})"
        yield f"deep{o}", f"(({a} {o} {b}) {o} ({c} {o} {d})) {o} {a}"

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
        yield "cmp_gt", f"({a} > {b}) ? {c} : {d}"
        yield "cmp_le", f"({a} <= {b}) ? {c} : {d}"
        yield "to_float", f"({ty})({a} + {b})"
        for o in ("&", "|", "^"):
            yield f"log{o}c", f"({a} {o} {b}) {o} {c}"
            yield f"logmix{o}", f"({a} {o} {b}) + {c}"
        yield "shl_var2", f"({a} << ({b} & 3)) + {c}"
        yield "shr_chain", f"({a} >> 2) >> ({b} & 3)"
        yield "absdiff", f"abs({a} - {b})"
        yield "minmax3", f"min(max({a}, {b}), {c})"
        yield "mul_add", f"({a} * {b}) + {c}"
        yield "mul_sub", f"({a} * {b}) - {c}"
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
        yield "imm_add", f"{a} + 2.0"
        yield "imm_chain", f"({a} * 2.0) + {b}"
        yield "recip", f"1.0 / {a}"
        yield "from_int", f"{ty}(int({a}) + 1)"
        yield "cmp_gt", f"({a} > {b}) ? {c} : {d}"
        yield "cmp_le", f"({a} <= {b}) ? {c} : {d}"
        yield "minmax3", f"min(max({a}, {b}), {c})"
        yield "clamp3", f"clamp({a}, {b}, {c})"
        yield "mix", f"mix({a}, {b}, {c})"
        yield "absdiff", f"fabs({a} - {b})"
        yield "sat_chain", f"saturate({a} * {b}) + {c}"
        for m in UNARY_F:
            yield f"modchain_{m[:4]}", f"({m.format(a)} + {b}) * {c}"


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
