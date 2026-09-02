#!/usr/bin/env python3
"""Reference decode of a corpus with dougallj/applegpu (community AGX1/G13 RE).

Emits: <hex>\t<length>\t<text>   (length 0 => the reference itself failed)
"""

import sys
import os

sys.path.insert(0, os.environ.get("APPLEGPU_REF_DIR", "../applegpu"))
import applegpu

PAD = bytes([0xCA, 0xFE, 0xBA, 0xBE]) * 8


def decode(raw):
    b = raw + PAD
    n = applegpu.opcode_to_number(b)
    for o in applegpu.instruction_descriptors:
        if o.matches(n):
            try:
                return o.decode_size(n), str(o.disassemble(n, pc=0))
            except Exception as e:
                return o.decode_size(n), "<<ref-error %s>>" % type(e).__name__
    return 0, "<<ref-nomatch>>"


if __name__ == "__main__":
    for line in open(sys.argv[1]):
        line = line.strip()
        if not line:
            continue
        hx = line.split(" ")[0]
        L, t = decode(bytes.fromhex(hx))
        print("%s\t%d\t%s" % (hx, L, " ".join(t.split())))
