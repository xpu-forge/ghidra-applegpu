#!/usr/bin/env python3
"""
Generate synthetic Apple GPU test binaries with known instruction encodings.

Creates .bin files exercising every opcode category, using hand-assembled
byte patterns from the AGX ISA reference (dougallj/applegpu).

These enable decode coverage testing without needing the Metal compiler.

Usage:
    python3 generate_synthetic_binaries.py [output_dir]
"""

import os
import struct
import sys

# ============================================================================
# Instruction encoding helpers
# ============================================================================


def pack16(opc):
    """Pack a 2-byte instruction."""
    return struct.pack("<H", opc)


def pack32(opc8, dst_raw=0, srcA_val=0, srcA_typ=0b1000):
    """Pack a 4-byte instruction (L=0)."""
    word0 = opc8 | (dst_raw << 7)  # opc in low bits, dst in [7:14], L=0
    word1 = srcA_val | (srcA_typ << 6)
    return struct.pack("<HH", word0, word1)


def pack48(
    opc8, dst_raw=0, srcA_val=0, srcA_typ=0b1000, srcB_val=0, srcB_typ=0b1000, Lbit=0
):
    """Pack a 6-byte instruction."""
    word0 = opc8 | (dst_raw << 7) | (Lbit << 15)
    word1 = srcA_val | (srcA_typ << 6)
    word2 = srcB_val | (srcB_typ << 6)
    return struct.pack("<HHH", word0, word1, word2)


def pack64(
    opc8,
    dst_raw=0,
    srcA_val=0,
    srcA_typ=0b1000,
    srcB_val=0,
    srcB_typ=0b1000,
    srcC_val=0,
    srcC_typ=0b1000,
    Lbit=0,
    sat=0,
):
    """Pack an 8-byte instruction."""
    word0 = opc8 | (sat << 6) | (dst_raw << 7) | (Lbit << 15)
    word1 = srcA_val | (srcA_typ << 6)
    word2 = srcB_val | (srcB_typ << 6)
    word3 = srcC_val | (srcC_typ << 6)
    return struct.pack("<HHHH", word0, word1, word2, word3)


def pack80(opc8, dst_raw=0, Lbit=1):
    """Pack a 10-byte instruction."""
    word0 = opc8 | (dst_raw << 7) | (Lbit << 15)
    return struct.pack("<HHHHH", word0, 0, 0, 0, 0)


# ============================================================================
# Test binary generators
# ============================================================================


def gen_all_2byte():
    """All 2-byte instructions."""
    instrs = b""
    instrs += pack16(0x0000)  # nop
    instrs += pack16(0x0038)  # wait (slots=0)
    instrs += pack16(0x0068)  # threadgroup_barrier
    instrs += pack16(0x00F5)  # memory_barrier
    instrs += pack16(0x0058)  # wait_pix
    instrs += pack16(0x0098)  # signal_pix
    instrs += pack16(0x0048)  # doorbell
    instrs += pack16(0x0008)  # trap
    instrs += pack16(0x0014)  # ret r0
    instrs += pack16(0x0088)  # stop
    return instrs


def gen_alu_int():
    """Integer ALU instructions."""
    instrs = b""
    # iadd r2, r0, r1 (opc=0x0E, L=0, neg=0, sat=0)
    instrs += pack64(0x0E, dst_raw=0x08, srcA_val=0, srcB_val=1)
    # iadd.sat r2, r0, r1
    instrs += pack64(0x0E, dst_raw=0x08, srcA_val=0, srcB_val=1, sat=1)
    # isub r3, r0, r1 (neg bit = bit 27 of word1, part of srcA_mod)
    w0 = 0x0E | (0x0C << 7)  # dst=r3
    w1 = 0 | (0b1000 << 6) | (1 << 11)  # srcA=r0, mod has neg
    w2 = 1 | (0b1000 << 6)  # srcB=r1
    instrs += struct.pack("<HHHH", w0, w1, w2, 0)
    # imad r4, r0, r1, r2 (opc=0x1E)
    instrs += pack64(0x1E, dst_raw=0x10, srcA_val=0, srcB_val=1, srcC_val=2)
    # imad.sat
    instrs += pack64(0x1E, dst_raw=0x10, srcA_val=0, srcB_val=1, srcC_val=2, sat=1)
    # imad L=1
    instrs += pack64(0x1E, dst_raw=0x10, srcA_val=0, srcB_val=1, srcC_val=2, Lbit=1)
    # bfi r5, r0, r1, r2 (opc=0x2E)
    instrs += pack64(0x2E, dst_raw=0x14, srcA_val=0, srcB_val=1, srcC_val=2)
    instrs += pack64(0x2E, dst_raw=0x14, srcA_val=0, srcB_val=1, srcC_val=2, Lbit=1)
    # stop
    instrs += pack16(0x0088)
    return instrs


def gen_mov_sr():
    """Move immediate and get_sr instructions."""
    instrs = b""
    # mov_imm16 r0, #0x1234 (opc=0x62, L=0, fmt=0)
    w0 = 0x62 | (0x00 << 7)  # dst=r0
    w1 = 0x1234
    instrs += struct.pack("<HH", w0, w1)
    # mov_imm16 r1, #0xABCD
    w0 = 0x62 | (0x04 << 7)
    w1 = 0xABCD
    instrs += struct.pack("<HH", w0, w1)
    # get_sr r2, sr48 (thread_position_in_threadgroup.x)
    w0 = 0x72 | (0x08 << 7)
    w1 = 48  # sr48
    instrs += struct.pack("<HH", w0, w1)
    # get_sr r3, sr80 (thread_position_in_grid.x)
    w0 = 0x72 | (0x0C << 7)
    w1 = 80
    instrs += struct.pack("<HH", w0, w1)
    # get_sr r4, sr0 (threadgroup_position_in_grid.x)
    w0 = 0x72 | (0x10 << 7)
    w1 = 0
    instrs += struct.pack("<HH", w0, w1)
    # get_sr r5, sr6 (threads_per_threadgroup.x)
    w0 = 0x72 | (0x14 << 7)
    w1 = 6
    instrs += struct.pack("<HH", w0, w1)
    instrs += pack16(0x0088)  # stop
    return instrs


def gen_float():
    """Floating-point instructions."""
    instrs = b""
    # funop: floor r0, r1 (opc=0x0A, funop_code=0x00)
    instrs += pack32(0x0A, dst_raw=0x00, srcA_val=1, srcA_typ=0b1000)
    # funop: rcp r2, r1 (funop_code=0x08 in bits 26-31)
    w0 = 0x0A | (0x08 << 7)
    w1 = 1 | (0b1000 << 6) | (0x08 << 10)  # srcA=r1, code=0x08 in high bits
    instrs += struct.pack("<HH", w0, w1)
    # fmul short (opc=0x1A, L=0)
    instrs += pack32(0x1A, dst_raw=0x04, srcA_val=0, srcA_typ=0b1000)
    # fadd short (opc=0x2A, L=0)
    instrs += pack32(0x2A, dst_raw=0x08, srcA_val=1, srcA_typ=0b1000)
    # fmul long (opc=0x1A, L=1)
    instrs += pack48(0x1A, dst_raw=0x04, srcA_val=0, srcB_val=1, Lbit=1)
    # fadd long (opc=0x2A, L=1)
    instrs += pack48(0x2A, dst_raw=0x08, srcA_val=0, srcB_val=1, Lbit=1)
    # ffma short (opc=0x3A, L=0, 6 bytes)
    instrs += pack48(0x3A, dst_raw=0x0C, srcA_val=0, srcB_val=1)
    # ffma long (opc=0x3A, L=1, 8 bytes)
    instrs += pack64(0x3A, dst_raw=0x0C, srcA_val=0, srcB_val=1, srcC_val=2, Lbit=1)
    # hmul (opc=0x16)
    instrs += pack32(0x16, dst_raw=0x04, srcA_val=0)
    # hadd (opc=0x26)
    instrs += pack32(0x26, dst_raw=0x08, srcA_val=1)
    # hfma short (opc=0x36, 6 bytes)
    instrs += pack48(0x36, dst_raw=0x0C, srcA_val=0, srcB_val=1)
    # fcmpsel short (opc=0x02, 8 bytes)
    instrs += pack64(0x02, dst_raw=0x04, srcA_val=0, srcB_val=1, srcC_val=2)
    instrs += pack16(0x0088)  # stop
    return instrs


def gen_flow():
    """Control flow instructions."""
    instrs = b""
    # if_icmp (opc=0x52, cf_type=00, 6 bytes)
    w0 = 0x52 | (0b00 << 9)  # cf_type=00 (if)
    instrs += struct.pack("<HHH", w0, 0, 0)
    # else_icmp (opc=0x52, cf_type=01)
    w0 = 0x52 | (0b01 << 9)
    instrs += struct.pack("<HHH", w0, 0, 0)
    # while_icmp (opc=0x52, cf_type=10)
    w0 = 0x52 | (0b10 << 9)
    instrs += struct.pack("<HHH", w0, 0, 0)
    # pop_exec (opc=0x52, cf_type=11)
    w0 = 0x52 | (0b11 << 9)
    instrs += struct.pack("<HHH", w0, 0, 0)
    # if_fcmp (opc=0x42)
    w0 = 0x42 | (0b00 << 9)
    instrs += struct.pack("<HHH", w0, 0, 0)
    # jmp_exec_any (op16=0xC000, 6 bytes)
    instrs += struct.pack("<HHH", 0xC000, 0x000C, 0)  # offset=12
    # jmp_exec_none (op16=0xC020, 6 bytes)
    instrs += struct.pack("<HHH", 0xC020, 0x0006, 0)  # offset=6
    # call (op16=0xC010, 6 bytes)
    instrs += struct.pack("<HHH", 0xC010, 0x0000, 0)  # offset=0
    # nop + stop
    instrs += pack16(0x0000)
    instrs += pack16(0x0088)
    return instrs


def gen_memory():
    """Memory instructions."""
    instrs = b""
    # device_load short (opc=0x05, 6 bytes, L=0)
    instrs += pack48(0x05, dst_raw=0x04, srcA_val=0, srcA_typ=0b1000)
    # device_load long (opc=0x05, 8 bytes, L=1)
    instrs += pack64(0x05, dst_raw=0x04, srcA_val=0, srcB_val=1, Lbit=1)
    # device_store (opc=0x45, 8 bytes)
    instrs += pack64(0x45, dst_raw=0x04, srcA_val=0, srcB_val=1)
    instrs += pack64(0x45, dst_raw=0x04, srcA_val=0, srcB_val=1, Lbit=1)
    # stack_load (opc=0x35, 6 bytes)
    instrs += pack48(0x35, dst_raw=0x04, srcA_val=0)
    # stack_store (opc=0xB5, 6 bytes)
    instrs += pack48(0xB5, dst_raw=0x04, srcA_val=0)
    # local_load (opc=0x69, 6 bytes)
    instrs += pack48(0x69, dst_raw=0x04, srcA_val=0)
    # local_store (opc=0x29, 6 bytes)
    instrs += pack48(0x29, dst_raw=0x04, srcA_val=0)
    # atomic (opc=0x15, 8 bytes)
    instrs += pack64(0x15, dst_raw=0x04, srcA_val=0, srcB_val=1)
    instrs += pack64(0x15, dst_raw=0x04, srcA_val=0, srcB_val=1, Lbit=1)
    # local_atomic (opc=0x65, 6 bytes)
    instrs += pack48(0x65, dst_raw=0x04, srcA_val=0)
    # uniform_store (opc=0xC5, 8 bytes)
    instrs += pack64(0xC5, dst_raw=0x04, srcA_val=0)
    instrs += pack16(0x0088)  # stop
    return instrs


def gen_texture():
    """Texture and image instructions."""
    instrs = b""
    # texture_sample short (opc=0x31, 8 bytes, L=0)
    instrs += pack64(0x31, dst_raw=0x04, srcA_val=0, srcB_val=1, srcC_val=2)
    # texture_sample long (opc=0x31, 10 bytes, L=1)
    instrs += pack80(0x31, dst_raw=0x04, Lbit=1)
    # texture_load short (opc=0x71, 8 bytes)
    instrs += pack64(0x71, dst_raw=0x04, srcA_val=0, srcB_val=1, srcC_val=2)
    # texture_load long (opc=0x71, 10 bytes)
    instrs += pack80(0x71, dst_raw=0x04, Lbit=1)
    # image_write short (opc=0xF1, 6 bytes)
    instrs += pack48(0xF1, dst_raw=0x04, srcA_val=0, srcB_val=1)
    # image_write long (opc=0xF1, 8 bytes)
    instrs += pack64(0xF1, dst_raw=0x04, srcA_val=0, srcB_val=1, srcC_val=2, Lbit=1)
    # ld_tile (opc=0x49, 8 bytes)
    instrs += pack64(0x49, dst_raw=0x04, srcA_val=0)
    instrs += pack64(0x49, dst_raw=0x04, srcA_val=0, Lbit=1)
    # st_tile (opc=0x09, 8 bytes)
    instrs += pack64(0x09, dst_raw=0x04, srcA_val=0)
    # iter (opc=0x21, 8 bytes)
    instrs += pack64(0x21, dst_raw=0x04, srcA_val=0)
    # zs_emit (opc=0x41, 4 bytes)
    instrs += pack32(0x41, dst_raw=0x00, srcA_val=0)
    # block_image_store (opc=0xB1, 10 bytes)
    instrs += pack80(0xB1, dst_raw=0x04)
    instrs += pack16(0x0088)  # stop
    return instrs


def gen_compute_kernel():
    """Realistic compute kernel pattern (SAXPY-like)."""
    instrs = b""
    # Prologue: read thread position
    # get_sr r2, sr80 (thread_position_in_grid.x)
    w0 = 0x72 | (0x08 << 7)
    instrs += struct.pack("<HH", w0, 80)
    # get_sr r3, sr48 (thread_position_in_threadgroup.x)
    w0 = 0x72 | (0x0C << 7)
    instrs += struct.pack("<HH", w0, 48)
    # get_sr r4, sr0 (threadgroup_position_in_grid.x)
    w0 = 0x72 | (0x10 << 7)
    instrs += struct.pack("<HH", w0, 0)
    # wait
    instrs += pack16(0x0038)
    # device_load (load x[id])
    instrs += pack64(0x05, dst_raw=0x14, srcA_val=0, srcB_val=2, Lbit=1)
    # device_load (load y[id])
    instrs += pack64(0x05, dst_raw=0x18, srcA_val=0, srcB_val=2, Lbit=1)
    # wait
    instrs += pack16(0x0038)
    # ffma r8, r5, r_alpha, r6 (y = a*x + y)
    instrs += pack64(0x3A, dst_raw=0x20, srcA_val=5, srcB_val=10, srcC_val=6, Lbit=1)
    # device_store (store y[id])
    instrs += pack64(0x45, dst_raw=0x20, srcA_val=0, srcB_val=2, Lbit=1)
    # wait
    instrs += pack16(0x0038)
    # stop
    instrs += pack16(0x0088)
    return instrs


def gen_comprehensive():
    """One binary exercising every opcode category."""
    instrs = b""
    instrs += gen_all_2byte()[:-2]  # omit final stop
    instrs += gen_mov_sr()[:-2]
    instrs += gen_alu_int()[:-2]
    instrs += gen_float()[:-2]
    instrs += gen_flow()[:-2]
    instrs += gen_memory()[:-2]
    instrs += gen_texture()  # includes final stop
    return instrs


# ============================================================================
# Main
# ============================================================================

BINARIES = {
    "all_2byte.bin": gen_all_2byte,
    "alu_integer.bin": gen_alu_int,
    "mov_and_sr.bin": gen_mov_sr,
    "float_ops.bin": gen_float,
    "control_flow.bin": gen_flow,
    "memory_ops.bin": gen_memory,
    "texture_ops.bin": gen_texture,
    "compute_kernel.bin": gen_compute_kernel,
    "comprehensive.bin": gen_comprehensive,
}

if __name__ == "__main__":
    output_dir = (
        sys.argv[1]
        if len(sys.argv) > 1
        else os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "test",
            "kernels",
        )
    )
    os.makedirs(output_dir, exist_ok=True)

    print(f"Generating synthetic Apple GPU test binaries in {output_dir}/")
    print()

    for name, gen_func in BINARIES.items():
        data = gen_func()
        path = os.path.join(output_dir, name)
        with open(path, "wb") as f:
            f.write(data)
        print(f"  {name:25s} {len(data):5d} bytes")

    print(f"\nGenerated {len(BINARIES)} test binaries.")
    print("Run decode_coverage.py --dir test/kernels/ to validate.")
