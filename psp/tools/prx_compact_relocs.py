#!/usr/bin/env python3
"""Rewrites a PRX from psp-prxgen with its relocations in the compact form Sony's own modules use.

psp-prxgen keeps the linker's relocations as they are: an 8-byte Elf32_Rel each, in sections of
type 0x700000A0. A module of vitals' takes thousands (one for each call, and for each address it
takes), and they're a sixth of libssl's file. The loader also takes them as a segment of type
0x700000A1, a byte stream of 16-bit commands, which is what Sony builds its modules with: a
relocation near the one before it takes two bytes, the rest four or six. Since the module manager
needs a block as large as the file (when that's larger than the module loaded), the file's size is
memory a game gives up.

What's written:
  - the ELF header, its two program headers (the module's one PT_LOAD and the relocations), the
    module's bytes and the relocations, and no section headers (Sony's modules carry none either; the
    loader reads them only when there's no relocation segment)
  - the module info's file offset in the PT_LOAD's p_paddr, as psp-prxgen writes it, so it stays in
    the 0x200 bytes the module manager reads first

The format (the PSP's loadcore reads it; as PPSSPP and uOFW have it):
  bytes 0-1  zero
  byte 2     flag bits, byte 3 type bits
  then the flag table and the type table, each starting with its own size (which is also entry 0)
  then commands: a 16-bit word (little-endian) of flag index | segment | type index | the rest,
  - an even flag sets the segment offsets are in; flag & 6 == 4: the offset follows, 32 bits
  - an odd flag relocates, against the segment in the command:
      flag & 6 == 0: the offset moves by the command's signed rest
      flag & 6 == 2: by the rest (the high bits) and the 16 bits after
      flag & 0x38 == 0x10: the low 16 bits of a HI16's address follow (its LO16's immediate)
  types: 2 R_MIPS_32, 4 R_MIPS_HI16 (with its low 16 bits), 5 R_MIPS_LO16, and R_MIPS_26 as 6 for
  a j and 7 for a jal, as Sony's modules have them (3, the 26-bit field alone, they don't use)

Before writing, the result is checked: the module is relocated both ways (the Elf32_Rel ones as
loadcore applies them, the commands as PPSSPP decodes them) at a few load addresses, and the bytes
have to match.

Usage: prx_compact_relocs.py in.prx out.prx
"""

import struct
import sys

PT_LOAD = 1
SHT_PSP_REL = 0x700000A0
PT_PSP_REL2 = 0x700000A1

R_MIPS_32, R_MIPS_26, R_MIPS_HI16, R_MIPS_LO16 = 2, 4, 5, 6
# The type table's entries, by ELF type (R_MIPS_26 by its instruction: 6 a j, 7 a jal)
COMPACT_TYPE = {R_MIPS_32: 2, R_MIPS_HI16: 4, R_MIPS_LO16: 5}
JUMP_TYPE = {2: 6, 3: 7}

FLAG_BITS = 3
SEGMENT_BITS = 1  # one PT_LOAD: loadcore takes one bit below three segments
TYPE_BITS = 3
REST_BITS = 16 - FLAG_BITS - SEGMENT_BITS - TYPE_BITS
# Flag table; entry 0 is its size (6, which no command names)
FLAG_SET_BASE = 1    # 0x04: segment, then the offset in 32 bits
FLAG_NEAR = 2        # 0x01: offset moved by the command's rest
FLAG_FAR = 3         # 0x03: by the rest and 16 bits more
FLAG_NEAR_LO16 = 4   # 0x11: as FLAG_NEAR, then a HI16's low 16 bits
FLAG_FAR_LO16 = 5    # 0x13: as FLAG_FAR, then a HI16's low 16 bits
FLAG_TABLE = bytes([6, 0x04, 0x01, 0x03, 0x11, 0x13])
TYPE_TABLE = bytes([6, 2, 4, 5, 6, 7])
TYPE_INDEX = {2: 1, 4: 2, 5: 3, 6: 4, 7: 5}


def fail(message):
    sys.exit("prx_compact_relocs: " + message)


def read_relocations(data):
    """The PT_LOAD and the Elf32_Rel relocations, each (offset, ELF type, the HI16's low bits)"""
    phoff, shoff = struct.unpack_from("<II", data, 0x1C)
    phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", data, 0x2A)
    segments = [struct.unpack_from("<8I", data, phoff + i * phentsize) for i in range(phnum)]
    if phnum != 1 or segments[0][0] != PT_LOAD:
        fail("expected one PT_LOAD, as psp-prxgen writes")
    load = segments[0]
    if load[2] != 0:
        fail("expected the PT_LOAD at address 0")
    image = data[load[1]:load[1] + load[4]]

    relocations = []
    for i in range(shnum):
        section = struct.unpack_from("<10I", data, shoff + i * shentsize)
        if section[1] != SHT_PSP_REL:
            continue
        entries = [struct.unpack_from("<II", data, section[4] + j * 8) for j in range(section[5] // 8)]
        for j, (offset, info) in enumerate(entries):
            kind = info & 0xFF
            if (info >> 8) & 0xFFFF:
                fail("relocation 0x%x is against a segment other than the one" % offset)
            if kind == 0:
                continue
            if offset + 4 > len(image) or offset & 3:
                fail("relocation at 0x%x is outside the module's bytes" % offset)
            if kind == R_MIPS_26:
                opcode = struct.unpack_from("<I", image, offset)[0] >> 26
                if opcode not in JUMP_TYPE:
                    fail("R_MIPS_26 at 0x%x isn't a j or a jal" % offset)
                compact = JUMP_TYPE[opcode]
            elif kind in COMPACT_TYPE:
                compact = COMPACT_TYPE[kind]
            else:
                fail("relocation type %d at 0x%x has no compact form" % (kind, offset))
            low = 0
            if kind == R_MIPS_HI16:
                # As loadcore pairs them: the next relocation that isn't a HI16, which is its LO16
                k = j + 1
                while k < len(entries) and entries[k][1] & 0xFF == R_MIPS_HI16:
                    k += 1
                if k == len(entries) or entries[k][1] & 0xFF != R_MIPS_LO16:
                    fail("HI16 at 0x%x has no LO16 after it" % offset)
                low = struct.unpack_from("<i", image, entries[k][0])[0] & 0xFFFF
            relocations.append((offset, kind, low, compact))
    relocations.sort(key=lambda r: r[0])
    return load, image, relocations


def encode(relocations):
    out = bytearray(b"\0\0" + bytes([FLAG_BITS, TYPE_BITS]) + FLAG_TABLE + TYPE_TABLE)
    # Offsets in segment 0, from 0
    out += struct.pack("<H", FLAG_SET_BASE) + struct.pack("<I", 0)
    position = 0
    near_limit = 1 << (REST_BITS - 1)
    for offset, kind, low, compact in relocations:
        delta = offset - position
        position = offset
        type_field = TYPE_INDEX[compact] << (FLAG_BITS + SEGMENT_BITS)
        hi16 = kind == R_MIPS_HI16
        if -near_limit <= delta < near_limit:
            flag = FLAG_NEAR_LO16 if hi16 else FLAG_NEAR
            command = flag | type_field | ((delta & ((1 << REST_BITS) - 1)) << (16 - REST_BITS))
            out += struct.pack("<H", command)
        else:
            if not -(near_limit << 16) <= delta < (near_limit << 16):
                fail("relocation at 0x%x is too far from the one before" % offset)
            flag = FLAG_FAR_LO16 if hi16 else FLAG_FAR
            high = (delta >> 16) & ((1 << REST_BITS) - 1)
            out += struct.pack("<HH", flag | type_field | (high << (16 - REST_BITS)), delta & 0xFFFF)
        if hi16:
            out += struct.pack("<H", low)
    return bytes(out)


def apply_elf32_rel(image, relocations, base):
    """The relocations as loadcore applies an Elf32_Rel section"""
    memory = bytearray(image)
    for offset, kind, low, _ in relocations:
        op = struct.unpack_from("<I", memory, offset)[0]
        if kind == R_MIPS_32:
            op = (op + base) & 0xFFFFFFFF
        elif kind == R_MIPS_26:
            target = (((op & 0x03FFFFFF) << 2) | ((base + offset) & 0xF0000000)) + base
            op = (op & 0xFC000000) | ((target >> 2) & 0x03FFFFFF)
        elif kind == R_MIPS_HI16:
            low_signed = low - 0x10000 if low & 0x8000 else low
            address = ((op << 16) + low_signed + base) & 0xFFFFFFFF
            op = (op & 0xFFFF0000) | (((address >> 15) + 1) >> 1 & 0xFFFF)
        elif kind == R_MIPS_LO16:
            op = (op & 0xFFFF0000) | ((op + base) & 0xFFFF)
        struct.pack_into("<I", memory, offset, op)
    return bytes(memory)


def apply_compact(image, stream, base):
    """The commands as PPSSPP's ElfReader::LoadRelocations2 reads them (one segment, at base)"""
    memory = bytearray(image)
    if stream[0] or stream[1]:
        fail("check: stream doesn't start with zero")
    flag_bits, type_bits, seg_bits = stream[2], stream[3], 1
    p = 4
    flag_table = stream[p:p + stream[p]]
    p += stream[p]
    type_table = stream[p:p + stream[p]]
    p += stream[p]
    rel_base = 0
    while p < len(stream):
        cmd = stream[p] | stream[p + 1] << 8
        p += 2
        flag = flag_table[cmd & ((1 << flag_bits) - 1)]
        kind = type_table[(cmd >> (flag_bits + seg_bits)) & ((1 << type_bits) - 1)]
        signed = cmd - 0x10000 if cmd & 0x8000 else cmd
        if flag & 1 == 0:
            if flag & 6 == 4:
                rel_base = struct.unpack_from("<I", stream, p)[0]
                p += 4
            else:
                rel_base = cmd >> (seg_bits + flag_bits)
            continue
        shift = type_bits + seg_bits + flag_bits
        if flag & 6 == 0:
            rel_base += signed >> shift
        elif flag & 6 == 2:
            rel_base += ((signed >> shift) << 16) | (stream[p] | stream[p + 1] << 8)
            p += 2
        else:
            rel_base = struct.unpack_from("<I", stream, p)[0]
            p += 4
        lo16 = 0
        if flag & 0x38 == 0x10:
            lo16 = stream[p] | stream[p + 1] << 8
            lo16 = lo16 - 0x10000 if lo16 & 0x8000 else lo16
            p += 2
        op = struct.unpack_from("<I", memory, rel_base)[0]
        if kind == 2:
            op = (op + base) & 0xFFFFFFFF
        elif kind in (6, 7):
            op = (op & 0xFC000000) | (((op & 0x03FFFFFF) + (base >> 2)) & 0x03FFFFFF)
            op = (op & 0x03FFFFFF) | (0x08000000 if kind == 6 else 0x0C000000)
        elif kind == 4:
            address = ((op << 16) + lo16 + base) & 0xFFFFFFFF
            if address & 0x8000:
                address += 0x10000
            op = (op & 0xFFFF0000) | ((address >> 16) & 0xFFFF)
        elif kind == 5:
            op = (op & 0xFFFF0000) | (((op & 0xFFFF) + base) & 0xFFFF)
        struct.pack_into("<I", memory, rel_base, op & 0xFFFFFFFF)
    return bytes(memory)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    data = open(sys.argv[1], "rb").read()
    if data[:4] != b"\x7fELF":
        fail("not an ELF: " + sys.argv[1])
    load, image, relocations = read_relocations(data)
    stream = encode(relocations)

    # User memory's addresses, a block's (0x100 aligned) and ones that carry into the high half
    for base in (0x08804000, 0x09625D00, 0x0968AD00, 0x08FF8100, 0x09FF8000):
        if apply_compact(image, stream, base) != apply_elf32_rel(image, relocations, base):
            fail("check: the compact relocations differ at 0x%08x" % base)

    header = bytearray(data[:0x34])
    phnum = 2
    load_offset = 0x34 + 32 * phnum
    load_offset = (load_offset + 15) & ~15
    rel_offset = (load_offset + len(image) + 15) & ~15
    struct.pack_into("<I", header, 0x1C, 0x34)   # e_phoff
    struct.pack_into("<I", header, 0x20, 0)      # e_shoff: none
    struct.pack_into("<H", header, 0x2A, 32)     # e_phentsize
    struct.pack_into("<H", header, 0x2C, phnum)
    struct.pack_into("<HHH", header, 0x2E, 0, 0, 0)  # e_shentsize, e_shnum, e_shstrndx
    module_info = load[3] - load[1]  # p_paddr: the module info's file offset
    out = bytearray(header)
    out += struct.pack("<8I", PT_LOAD, load_offset, load[2], load_offset + module_info,
                       load[4], load[5], load[6], load[7])
    out += struct.pack("<8I", PT_PSP_REL2, rel_offset, 0, 0, len(stream), 0, 0, 0x10)
    out += b"\0" * (load_offset - len(out))
    out += image
    out += b"\0" * (rel_offset - len(out))
    out += stream
    if load_offset + module_info + 0x34 > 0x200:
        fail("the module info isn't in the first 0x200 bytes")
    open(sys.argv[2], "wb").write(out)
    print("%s: %d relocations, %d bytes as Elf32_Rel, %d compact; file %d -> %d"
          % (sys.argv[2], len(relocations), len(relocations) * 8, len(stream), len(data), len(out)))


if __name__ == "__main__":
    main()
