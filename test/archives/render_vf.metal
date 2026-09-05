#include <metal_stdlib>
using namespace metal;
struct VOut { float4 pos [[position]]; float2 uv; };
vertex VOut vmain(uint vid [[vertex_id]], const device float4* verts [[buffer(0)]]) {
    VOut o; float4 v = verts[vid];
    o.pos = float4(v.xy * 2.0 - 1.0, 0.0, 1.0); o.uv = v.zw * 0.5 + 0.5; return o;
}
fragment float4 fmain(VOut in [[stage_in]], const device float* tint [[buffer(0)]]) {
    float g = in.uv.x * in.uv.y * tint[0]; return float4(g, g*0.5, 1.0-g, 1.0);
}
