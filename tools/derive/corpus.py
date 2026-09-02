"""Shader corpus for measuring decode coverage.

The point of a corpus is to decide what to work on next from evidence rather
than from taste. Each entry is a Metal expression over buffers a, b, c, d of a
given scalar type; the harness compiles it, extracts native code and asks the
decoder to consume the whole stream. What fails, and how often, is the worklist.
"""

TYPES = ("float", "half", "int", "uint")

BINARY = ("+", "-", "*")
UNARY_F = ("fabs({0})", "-({0})", "-fabs({0})", "saturate({0})")
MATH_1 = (
    "floor",
    "ceil",
    "trunc",
    "rint",
    "sqrt",
    "rsqrt",
    "exp2",
    "log2",
    "fract",
    "sign",
)
MATH_2 = ("min", "max", "fmod", "step", "pow")
INT_1 = ("abs", "clz", "popcount")
INT_2 = ("min", "max")


def pressure_expressions(ty):
    """Shapes that keep many values live, so operands land in HIGH registers.

    Candidate operand encodings are indistinguishable when the byte they read
    is zero: raw, halved and tagged all agree there. Most corpus shapes use two
    or three registers, so most operand fields are 0x00 or 0x04 and the solver
    cannot separate the candidates. These deliberately keep six to eight values
    live across the operation under test, which pushes fields to 0x0a and above
    where the three readings diverge.
    """
    v = [f"{n}[idx]" for n in NAMES]
    isint = ty in ("int", "uint")
    ops = ("+", "-", "*") if not isint else ("+", "-", "*", "&", "|", "^")
    for o in ops:
        # every input live across the operation under test
        allsum = " + ".join(v[:8])
        yield f"hp_{o}_8", f"(({v[0]} {o} {v[1]}) {o} ({v[2]} {o} {v[3]})) + ({allsum})"
        yield f"hp_{o}_6", f"(({v[0]} {o} {v[1]}) {o} {v[4]}) + ({' + '.join(v[:6])})"
        yield (
            f"hp_{o}_deep",
            (
                f"((({v[0]} {o} {v[1]}) {o} ({v[2]} {o} {v[3]})) {o} "
                f"(({v[4]} {o} {v[5]}) {o} ({v[6]} {o} {v[7]})))"
            ),
        )
    if not isint:
        for fn in ("floor", "exp2", "rsqrt", "fract"):
            yield f"hp_{fn}", (f"{fn}({v[0]} + {v[1]}) + ({' + '.join(v[:8])})")
        yield (
            "hp_sel",
            f"select({v[0]}, {v[1]}, {v[2]} > {v[3]}) + ({' + '.join(v[:8])})",
        )
        yield "hp_minmax", f"min(max({v[0]}, {v[1]}), {v[2]}) + ({' + '.join(v[:8])})"
    else:
        yield "hp_shift", f"({v[0]} << ({v[1]} & 7)) + ({' + '.join(v[:8])})"
        yield "hp_pop", f"popcount({v[0]}) + ({' + '.join(v[:8])})"
        yield "hp_cmp", f"(({v[0]} < {v[1]}) ? {v[2]} : {v[3]}) + ({' + '.join(v[:8])})"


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


NAMES = "abcdefgh"


def kernel(ty, expr, nbuf=4):
    names = NAMES[:nbuf]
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


def all_shaders():
    """Yield (type, label, expr, nbuf) over the whole corpus.

    Tools should iterate this rather than expressions() alone, so the
    high-pressure shapes -- which are the only ones that separate several
    operand encodings -- are not silently left out of a derivation.
    """
    for ty in TYPES:
        for label, expr in expressions(ty):
            yield ty, label, expr, 4
        for label, expr in pressure_expressions(ty):
            yield ty, f"hp_{label}", expr, 8
