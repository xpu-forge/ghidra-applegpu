# Apple GPU Instruction Encoding Reference

## Overview

Apple GPU (AGX) instructions are **variable-length** (2-12 bytes, always 2-byte aligned).
Little-endian. The opcode is in the low byte(s).

## L-Bit (Bit 15)

Controls short vs long form for each instruction:
- **L=0**: Short form — trailing bytes omitted, treated as zero
- **L=1**: Long form — full instruction length used

Each opcode has exactly two possible lengths: `(short_size, long_size)`.

## Instruction Lengths by Opcode

| Hex | Name | Short | Long | Category |
|-----|------|-------|------|----------|
| 0x00 | nop | 2 | — | Control |
| 0x02 | fcmpsel | 8 | 10 | Float |
| 0x05 | device_load | 8 | 8 | Memory |
| 0x08 | trap | 2 | — | Control |
| 0x09 | image_write | 8 | 8 | Texture |
| 0x0A | funop | 4 | 6 | Float |
| 0x0E | iadd/isub | 8 | 8 | ALU |
| 0x12 | icmpsel | 8 | 10 | ALU |
| 0x14 | ret | 2 | — | Control |
| 0x15 | atomic | 8 | 8 | Memory |
| 0x16 | hmul | 4 | 6 | Float16 |
| 0x1A | fmul | 4 | 6 | Float |
| 0x1E | imad | 8 | 8 | ALU |
| 0x26 | hadd | 4 | 6 | Float16 |
| 0x29 | local_store | 4 | 6 | Memory |
| 0x2A | fadd | 4 | 6 | Float |
| 0x31 | texture_sample | 8 | 10 | Texture |
| 0x35 | stack_load | 6 | 8 | Memory |
| 0x36 | hfma | 6 | 8 | Float16 |
| 0x38 | wait | 2 | — | Control |
| 0x3A | ffma | 6 | 8 | Float |
| 0x3E | convert/bitops | 6 | 6 | ALU |
| 0x42 | if_fcmp | 6 | 6 | Control |
| 0x45 | device_store | 8 | 8 | Memory |
| 0x49 | ld_tile/st_tile | 8 | 8 | Texture |
| 0x52 | if_icmp/else/while/pop | 6 | 6 | Control |
| 0x62 | mov_imm | 4/6 | 6/8 | ALU |
| 0x65 | local_atomic | 6 | 6 | Memory |
| 0x69 | local_load | 4 | 6 | Memory |
| 0x71 | texture_load | 8 | 10 | Texture |
| 0x72 | get_sr | 4 | — | ALU |
| 0x7E | bitop | 6 | 6 | ALU |
| 0x88 | stop | 2 | — | Control |
| 0xB5 | stack_store | 6 | 8 | Memory |
| 0xC5 | uniform_store | 8 | 8 | Memory |
| 0xD2 | mov | varies | varies | ALU |
| 0xF5 | memory_barrier | 2 | — | Memory |

## Source Operand Encoding (ALUSrcDesc)

Each ALU source operand is encoded in ~12 bits:
- Bits [0:5] — register/immediate value (6-bit base)
- Bits [6:9] — type flags (GPR16/32/64, uniform, immediate)
- Bits [10:11] — modifiers (float: abs/neg)
- Extended bits elsewhere in the instruction expand the register index

### Type Flags

| Flags | Operand Type |
|-------|-------------|
| 0b00xx | 8-bit immediate |
| 0b01xx | Uniform register (16/32-bit) |
| 0b10xx | GPR (16/32-bit) |
| 0b11xx | GPR 64-bit (register pair) |

Low 2 bits encode cache/discard hints.

## Register File

| Class | Count | Width | Encoding |
|-------|-------|-------|----------|
| GPR (r0-r127) | 128 | 32-bit | 7-bit index |
| GPR half (r0l-r127h) | 256 | 16-bit | 8-bit index |
| GPR pair (r0_r1, ...) | 64 | 64-bit | pair index |
| Uniform (u0-u255) | 256 | 32-bit | 8-bit index |
| Special (sr0-sr127) | 128 | 32-bit | 8-bit index |
