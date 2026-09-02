import sys
import tempfile
import collections

sys.path.insert(0, "/tmp/agx_simd")
sys.path.insert(0, "/tmp/agx_simd/tools/derive")
import agx_decode as D
import simdcorpus as SC
from shaderbuild import build, BuildError

EXTRA = []
for d in (1, 2, 3, 4, 8, 16, 31):
    EXTRA += [
        ("float", f"up{d}", f"simd_shuffle_up(a[idx], {d}u)", 2),
        ("float", f"dn{d}", f"simd_shuffle_down(a[idx], {d}u)", 2),
    ]
for d in (1, 2, 3):
    EXTRA += [
        ("float", f"qup{d}", f"quad_shuffle_up(a[idx], {d}u)", 2),
        ("float", f"qdn{d}", f"quad_shuffle_down(a[idx], {d}u)", 2),
    ]
EXTRA += [
    ("float", "shufreg", "simd_shuffle(a[idx],(uint)b[idx])", 2),
    ("float", "xorreg", "simd_shuffle_xor(a[idx],(uint)b[idx])", 2),
    ("float", "upreg", "simd_shuffle_up(a[idx],(uint)b[idx])", 2),
    ("float", "dnreg", "simd_shuffle_down(a[idx],(uint)b[idx])", 2),
    ("float", "bcastfirst", "simd_broadcast_first(a[idx])", 2),
    ("float", "bcastfuse", "simd_broadcast_first(a[idx])+b[idx]", 2),
    ("uint", "ballot", "(uint)((simd_vote::vote_t)simd_ballot(a[idx]>0))", 2),
    ("uint", "qballot", "(uint)((quad_vote::vote_t)quad_ballot(a[idx]>0))", 2),
    ("uint", "mask", "(uint)((simd_vote::vote_t)simd_active_threads_mask())", 2),
    ("uint", "all", "simd_all(a[idx]>0)?1u:0u", 2),
    ("uint", "any", "simd_any(a[idx]>0)?1u:0u", 2),
    ("uint", "isfirst", "simd_is_first()?1u:0u", 2),
]
tot = til = cons = 0
vs = ts = 0
fails = collections.Counter()
ex = {}
with tempfile.TemporaryDirectory() as td:
    for ty, lbl, e, nb in list(SC.all_shaders()) + EXTRA:
        try:
            text = build(SC.kernel(ty, e, nb), "s", td)
        except BuildError:
            continue
        tot += 1
        try:
            insns = list(D.decode(text))
        except Exception as err:
            k = str(err).split(" at ")[0]
            fails[k[:70]] += 1
            ex.setdefault(k[:70], (ty, e))
            continue
        til += 1
        ops = [i for i in insns if i.kind not in ("load", "store", "end", "preamble")]
        written = {i.raw[3] for i in insns if i.kind == "load"}
        ok = True
        for i in ops:
            for s, _ in i.srcs or ():
                ts += 1
                if s in written:
                    vs += 1
                else:
                    ok = False
            if i.dest is not None:
                written.add(i.dest)
        store = next((i for i in insns if i.kind == "store"), None)
        w = [i.raw[3] for i in insns if i.kind == "load"] + [
            o.dest for o in ops if o.dest is not None
        ]
        if store is None or store.raw[3] not in w:
            ok = False
        if ok:
            cons += 1
        else:
            fails["tiles, operand/dataflow inconsistent"] += 1
            ex.setdefault("tiles, operand/dataflow inconsistent", (ty, e))
print(f"  simd corpus      : {tot} builds")
print(f"  tiles end to end : {til}/{tot}")
print(f"  dataflow ok      : {cons}/{tot}")
print(f"  sources valid    : {vs}/{ts}  ({100 * vs / ts if ts else 0:.1f}%)")
for k, n in fails.most_common(12):
    print(f"    {n:4}x {k}   e.g. {ex.get(k)}")
