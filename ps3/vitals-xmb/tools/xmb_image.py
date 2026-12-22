#!/usr/bin/env python3
"""vitals' libssl and libhttp as one image for the XMB's own code: written over its libhttp and SSL-C
(xmb_493.h's block, one run of code that only their exports reach), so the XMB runs vitals' TLS and
HTTP without a module loaded beside its own. The boot plugin's loader takes it from there.

    vitals-xmb/tools/xmb_image.py --libssl build/vitals-ssl/libssl.prx
                                  --libhttp build/vitals-http/libhttp.prx
                                  [--header vitals-xmb/src/xmb_493.h] --out build/xmb_image.bin

The code goes where it will run, so everything that points into code is set here: libssl's at the
block's start, then libhttp's, then the bridge, an island for each of the XMB's 315 exports, and
room for the XMB's own binary search (the one function of the block the rest of the XMB calls
directly, copied there from the console's XMB by the loader: the image carries no code of Sony's).
The data goes wherever the loader gets memory for it, so what points into data is left to it, as a
list of fixups against the data's address. So are the imports (liblv2, libnet, libfs: their
functions' descriptors, from the loader's own imports); libhttp's of cellSsl are libssl's own
functions, set here as fixups too.

The image, big-endian u32s throughout, in the order the loader reads it in one pass (the code last,
which it streams to the XMB with the code fixups it has read by then):

    header (16 words): magic "VXMI", version, block start, block size, block's FNV-1a, code size,
        data size in the file, data size in memory (the rest zeroed), fixup count, import count,
        export count, start count, keep address, keep size, bridge address, FNV-1a of the rest
    data (data size in the file, padded to 4)
    fixups, the code's first (by where, so a stream meets them in order): where (data offset with bit 31 set, else code offset), kind (ELF's: 1 ADDR32,
        4 ADDR16_LO, 5 ADDR16_HI, 6 ADDR16_HA, 38 ADDR64; a 16-bit one's offset is its halfword's,
        an instruction's low half), data offset its value is (the data's address plus this)
    imports: data offset of the slot (which gets the function's descriptor), library (0
        sysPrxForUser, 1 sys_net, 2 sys_fs), NID
    exports, xmb_493.h's order (k_xmb_ssl, then k_xmb_http): library (0 cellSsl, 1 cellHttp,
        2 cellHttpUtil), NID, data offset of vitals' descriptor, the address of its island (which
        puts that descriptor in r11 and jumps to the bridge)
    starts: data offset of each module_start's descriptor, libssl's first
    code (code size bytes, a multiple of 4)"""

import argparse
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "tools"))
from prx import Prx  # noqa: E402

MAGIC = 0x56584D49  # "VXMI"
VERSION = 1
HEADER_WORDS = 16
DATA_FLAG = 0x80000000

# ELF's PPC64 relocation types, the ones PRXs carry
ADDR32, ADDR16_LO, ADDR16_HI, ADDR16_HA, ADDR64 = 1, 4, 5, 6, 38
KINDS = {ADDR32, ADDR16_LO, ADDR16_HI, ADDR16_HA, ADDR64}
PRX_RELOCATIONS = 0x700000A4
ABSOLUTE = 0xFF

IMPORT_LIBRARIES = ("sysPrxForUser", "sys_net", "sys_fs")
EXPORT_LIBRARIES = ("cellSsl", "cellHttp", "cellHttpUtil")
MODULE_START = 0xBC9A0086

# The bridge: an island puts vitals' descriptor in r11 and jumps here. vitals' function needs its own
# TOC, and the XMB's direct calls don't load theirs back after a call (their callee shared it), so
# this keeps the XMB's TOC and the return address in a frame of its own, calls vitals' function
# through its descriptor, and gives both back. The frame is 128 bytes: the ABI's 48 of linkage area
# and 64 of parameter save area, which a variadic callee writes its register arguments into
# (BIO_printf), and 16 more; the XMB's calls pass at most 7 arguments, all in registers. r0, r11 and
# r12 are free at any function's start. As it assembles:
#     mflr 0; std 0,16(1); stdu 1,-128(1); std 2,40(1); lwz 0,0(11); lwz 2,4(11); mtctr 0; bctrl;
#     ld 2,40(1); addi 1,1,128; ld 0,16(1); mtlr 0; blr
BRIDGE = (0x7C0802A6, 0xF8010010, 0xF821FF81, 0xF8410028, 0x800B0000, 0x804B0004, 0x7C0903A6,
          0x4E800421, 0xE8410028, 0x38210080, 0xE8010010, 0x7C0803A6, 0x4E800020)
ISLAND_WORDS = 6


class TooBig(SystemExit):
    """The modules' code doesn't fit the XMB's block (a SystemExit, so it ends the script with its
    message unless --skip-too-big catches it)"""


def lis(register, value):
    return 0x3C000000 | register << 21 | (value & 0xFFFF)


def ori(register, value):
    return 0x60000000 | register << 21 | register << 16 | (value & 0xFFFF)


MTCTR_R12 = 0x7D8903A6
BCTR = 0x4E800420


def fnv1a(data):
    value = 0x811C9DC5
    for byte in data:
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value


def align(value, alignment, remainder=0):
    """The first address from value that is remainder past a multiple of alignment: a segment placed
    there keeps each of its sections aligned as it was linked"""
    return value + (remainder - value) % alignment


def half(kind, value):
    """What a 16-bit relocation puts in an instruction's low half"""
    if kind == ADDR16_LO:
        return value & 0xFFFF
    if kind == ADDR16_HI:
        return value >> 16 & 0xFFFF
    return (value + 0x8000) >> 16 & 0xFFFF


def patch(buffer, offset, kind, value):
    """One relocation's value written in, as the system's loader writes it"""
    if kind == ADDR32:
        struct.pack_into(">I", buffer, offset, value & 0xFFFFFFFF)
    elif kind == ADDR64:
        struct.pack_into(">Q", buffer, offset, value & 0xFFFFFFFFFFFFFFFF)
    elif kind in (ADDR16_LO, ADDR16_HI, ADDR16_HA):
        # A 16-bit relocation's offset is the halfword's own: an instruction's low half is 2 past it
        struct.pack_into(">H", buffer, offset, half(kind, value))
    else:
        raise ValueError(f"relocation type {kind}")


class Module:
    """A PRX's two segments and its relocations, as its file has them"""

    def __init__(self, path):
        self.path = path
        self.prx = Prx(path)
        data = self.prx.data
        phoff = struct.unpack_from(">Q", data, 0x20)[0]
        loads, relocations = [], None
        for i in range(struct.unpack_from(">H", data, 0x38)[0]):
            kind, _flags, offset, vaddr, _paddr, filesz, memsz, alignment = struct.unpack_from(
                ">IIQQQQQQ", data, phoff + 56 * i)
            if kind == 1:
                loads.append((offset, vaddr, filesz, memsz))
            elif kind == PRX_RELOCATIONS:
                relocations = (offset, filesz)
        if len(loads) != 2 or relocations is None:
            raise ValueError(f"{path}: expected two segments and relocations")
        (self.text_offset, self.text_vaddr, self.text_size, text_memsz), \
            (self.data_offset, self.data_vaddr, self.data_file_size, self.data_size) = loads
        # What each segment's sections need (a segment's own alignment is the console's page size)
        self.text_align = self.section_alignment(self.text_vaddr, self.text_size)
        self.data_align = self.section_alignment(self.data_vaddr, self.data_size)
        if text_memsz != self.text_size:
            raise ValueError(f"{path}: code with zeroed space")
        self.text = bytearray(data[self.text_offset:self.text_offset + self.text_size])
        self.data = bytearray(data[self.data_offset:self.data_offset + self.data_file_size])
        self.relocations = []
        offset, size = relocations
        for at in range(offset, offset + size, 24):
            where, _unknown, value_segment, where_segment, kind, addend = struct.unpack_from(">QHBBIQ", data, at)
            if kind not in KINDS or where_segment not in (0, 1) or value_segment not in (0, 1, ABSOLUTE):
                raise ValueError(f"{path}: relocation type {kind} in segment {where_segment} of {value_segment}")
            self.relocations.append((where_segment, where, kind, value_segment, addend))

    def section_alignment(self, start, size):
        """The largest alignment a section in [start, start + size) asks for, at least 4"""
        data = self.prx.data
        shoff = struct.unpack_from(">Q", data, 0x28)[0]
        largest = 4
        for i in range(struct.unpack_from(">H", data, 0x3C)[0]):
            _name, _kind, flags, address, _offset, section_size, _link, _info, alignment, _entsize = \
                struct.unpack_from(">IIQQQQIIQQ", data, shoff + 64 * i)
            if flags & 2 and section_size and start <= address < start + size:  # SHF_ALLOC
                largest = max(largest, alignment)
        return largest

    def data_vaddr_offset(self, vaddr):
        """A data address of the module's, as an offset in its data"""
        if not self.data_vaddr <= vaddr < self.data_vaddr + self.data_size:
            raise ValueError(f"{self.path}: {vaddr:#x} isn't in its data")
        return vaddr - self.data_vaddr

    def exports(self):
        return {library: {nid: address for nid, address in entries}
                for library, _functions, _variables, entries in self.prx.exports()}

    def imports(self):
        """{library: [(nid, the slot's offset in the data)]}: the slot is the table's entry, which the
        loader fills with the function's descriptor"""
        result = {}
        _n, _a, _v, _t, _es, _ee, start, end = self.prx.info()
        for at, _size in self.prx._entries(start, end):
            functions = self.prx.u16(at + 6)
            name, nids, slots = self.prx.u32(at + 0x10), self.prx.u32(at + 0x14), self.prx.u32(at + 0x18)
            result[self.prx.text(name)] = [(self.prx.u32(nids + 4 * i), self.data_vaddr_offset(slots + 4 * i))
                                           for i in range(functions)]
        return result


def relocate(modules, code_bases, data_bases):
    """Every module loaded at those addresses (code and data), as the system's loader would: the
    reference the image is checked against (tests), and what the image's code gets"""
    result = []
    for module, code_base, data_base in zip(modules, code_bases, data_bases):
        text, data = bytearray(module.text), bytearray(module.data)
        for where_segment, where, kind, value_segment, addend in module.relocations:
            value = addend if value_segment == ABSOLUTE else (code_base if value_segment == 0 else data_base) + addend
            patch(text if where_segment == 0 else data, where, kind, value)
        result.append((text, data))
    return result


def read_header(path):
    """xmb_493.h's block and keep, and the XMB's exports in its tables' order: (library, NID)"""
    with open(path, encoding="utf-8") as file:
        text = file.read()
    defines = {name: int(value, 0) for name, value in re.findall(r"#define (XMB_\w+) (0x[0-9A-Fa-f]+|\d+)u", text)}
    for name in ("XMB_BLOCK_START", "XMB_BLOCK_END", "XMB_BLOCK_FNV1A", "XMB_KEEP", "XMB_KEEP_SIZE"):
        if name not in defines:
            sys.exit(f"{path}: no {name} (vsh_ssl.py --header writes it)")
    exports = []
    for table in ("k_xmb_ssl", "k_xmb_http"):
        body = re.search(table + r"\[[^]]*\] = \{(.*?)\n\};", text, re.S)
        if not body:
            sys.exit(f"{path}: no {table}")
        exports += [(int(library), int(nid, 16)) for library, nid in
                    re.findall(r"\{(\d)u, 0x([0-9A-F]{8})u,", body.group(1))]
    return defines, exports


def build(libssl, libhttp, defines, xmb_exports):
    """The image's bytes, and what went where (for the report and the tests)"""
    block_start, block_end = defines["XMB_BLOCK_START"], defines["XMB_BLOCK_END"]
    modules = (libssl, libhttp)

    # Where everything goes: each module's code at its alignment, the bridge, the islands, the keep
    code_bases, at = [], block_start
    for module in modules:
        at = align(at, module.text_align, module.text_vaddr % module.text_align)
        code_bases.append(at)
        at += module.text_size
    bridge = align(at, 16)
    islands = bridge + 4 * len(BRIDGE)
    keep = align(islands + 4 * ISLAND_WORDS * len(xmb_exports), 16)
    code_end = keep + defines["XMB_KEEP_SIZE"]
    if code_end > block_end:
        raise TooBig(f"the image's code ends at {code_end:#x}, past the block's end at {block_end:#x}")
    data_offsets, size = [], 0
    for module in modules:
        size = align(size, module.data_align, module.data_vaddr % module.data_align)
        data_offsets.append(size)
        size += module.data_size
    data_size = align(size, 16)

    # The code, relocated where it runs; the data as it is, with a fixup wherever data is pointed at
    code = bytearray(code_end - block_start)
    data = bytearray(data_size)
    fixups = {}
    # Data at 0: what the code holds then is what it holds less the data's address; a code word a
    # fixup covers gets it all from the fixup
    relocated = relocate(modules, code_bases, data_offsets)
    for module, code_base, data_offset, (text, module_data) in zip(modules, code_bases, data_offsets, relocated):
        code[code_base - block_start:code_base - block_start + len(text)] = text
        data[data_offset:data_offset + len(module_data)] = module_data
        for where_segment, where, kind, value_segment, addend in module.relocations:
            if value_segment == 1:
                location = (code_base - block_start + where) if where_segment == 0 else (DATA_FLAG | data_offset + where)
                fixups[location] = (kind, data_offset + addend)

    # Imports: libhttp's cellSsl from libssl's exports (a fixup to its descriptor); the system's for
    # the loader. A slot's own relocation (to the stub it starts out with) is dropped
    ssl_exports = libssl.exports()
    imports = []
    for module, data_offset in zip(modules, data_offsets):
        for library, entries in module.imports().items():
            for nid, slot in entries:
                location = DATA_FLAG | data_offset + slot
                fixups.pop(location, None)
                if library == "cellSsl" and module is libhttp:
                    if nid not in ssl_exports.get("cellSsl", {}):
                        sys.exit(f"libhttp imports cellSsl {nid:#010x}, which libssl doesn't export")
                    fixups[location] = (ADDR32, data_offsets[0] + libssl.data_vaddr_offset(ssl_exports["cellSsl"][nid]))
                elif library in IMPORT_LIBRARIES:
                    imports.append((data_offset + slot, IMPORT_LIBRARIES.index(library), nid))
                else:
                    sys.exit(f"{module.path} imports {library}, which the loader can't give it")
                struct.pack_into(">I", data, data_offset + slot, 0)

    # The bridge, then an island per XMB export: vitals' descriptor in r11 (fixups), the bridge in r12
    struct.pack_into(f">{len(BRIDGE)}I", code, bridge - block_start, *BRIDGE)
    export_rows = []
    by_library = [libssl.exports(), libhttp.exports(), libhttp.exports()]
    for i, (library, nid) in enumerate(xmb_exports):
        name = EXPORT_LIBRARIES[library]
        module = modules[0 if library == 0 else 1]
        address = by_library[library].get(name, {}).get(nid)
        if address is None:
            sys.exit(f"vitals has no {name} {nid:#010x}, which the XMB exports")
        descriptor = data_offsets[0 if library == 0 else 1] + module.data_vaddr_offset(address)
        island = islands + 4 * ISLAND_WORDS * i
        offset = island - block_start
        struct.pack_into(">6I", code, offset, lis(11, 0), ori(11, 0), lis(12, bridge >> 16), ori(12, bridge),
                         MTCTR_R12, BCTR)
        fixups[offset + 2] = (ADDR16_HI, descriptor)
        fixups[offset + 6] = (ADDR16_LO, descriptor)
        export_rows.append((library, nid, descriptor, island))

    starts = []
    for module, data_offset in zip(modules, data_offsets):
        own = module.exports().get(None, {})
        if MODULE_START not in own:
            sys.exit(f"{module.path}: no module_start")
        starts.append(data_offset + module.data_vaddr_offset(own[MODULE_START]))

    # What a fixup covers holds 0 where its value goes: the loader writes the value in, as the
    # system's loader writes a relocation's
    for location, (kind, _addend) in fixups.items():
        buffer, offset = (data, location & ~DATA_FLAG) if location & DATA_FLAG else (code, location)
        patch(buffer, offset, kind, 0)

    fixup_rows = sorted((location, kind, addend) for location, (kind, addend) in fixups.items())
    # The loader patches the code a piece at a time: no fixup there may run past a word
    for location, kind, _addend in fixup_rows:
        if not location & DATA_FLAG and kind == ADDR64:
            sys.exit(f"a 64-bit fixup in the code, at {block_start + location:#x}")
    # The data as far as libhttp's file has it: past that it's zeroed space, which the loader zeroes
    data_file_size = data_offsets[1] + libhttp.data_file_size
    body = bytearray(data[:data_file_size] + bytes(align(data_file_size, 4) - data_file_size))
    for row in fixup_rows:
        body += struct.pack(">3I", *row)
    for row in imports:
        body += struct.pack(">3I", *row)
    for row in export_rows:
        body += struct.pack(">4I", *row)
    for row in starts:
        body += struct.pack(">I", row)
    body += code
    header = struct.pack(f">{HEADER_WORDS}I", MAGIC, VERSION, block_start, block_end - block_start,
                         defines["XMB_BLOCK_FNV1A"], len(code), data_file_size, data_size, len(fixup_rows),
                         len(imports), len(export_rows), len(starts), keep, defines["XMB_KEEP_SIZE"], bridge,
                         fnv1a(body))
    layout = {"code_bases": code_bases, "data_offsets": data_offsets, "bridge": bridge, "islands": islands,
              "keep": keep, "code_end": code_end, "data_size": data_size}
    return header + bytes(body), layout


def parse(image):
    """The image's parts (the loader's view of it; for the tests)"""
    words = struct.unpack_from(f">{HEADER_WORDS}I", image, 0)
    (magic, version, block_start, block_size, block_sum, code_size, data_file_size, data_size, fixup_count,
     import_count, export_count, start_count, keep, keep_size, bridge, body_sum) = words
    if magic != MAGIC or version != VERSION:
        raise ValueError("not an image of this version")
    body = image[4 * HEADER_WORDS:]
    if fnv1a(body) != body_sum:
        raise ValueError("the image's checksum doesn't match")
    data = body[:data_file_size]
    at = align(data_file_size, 4)

    def rows(count, width):
        nonlocal at
        result = [struct.unpack_from(f">{width}I", body, at + 4 * width * i) for i in range(count)]
        at += 4 * width * count
        return result
    fixups, imports, exports = rows(fixup_count, 3), rows(import_count, 3), rows(export_count, 4)
    starts = [row[0] for row in rows(start_count, 1)]
    code = body[at:at + code_size]
    at += code_size
    if at != len(body):
        raise ValueError("the image's sizes don't add up")
    return {"block_start": block_start, "block_size": block_size, "block_fnv1a": block_sum, "code": code,
            "data": data, "data_size": data_size, "fixups": fixups, "imports": imports, "exports": exports,
            "starts": starts, "keep": keep, "keep_size": keep_size, "bridge": bridge}


def load(image, data_address):
    """What the loader makes of the image with its data at data_address: (code, data), imports left
    empty (for the tests)"""
    parts = parse(image)
    code, data = bytearray(parts["code"]), bytearray(parts["data_size"])
    data[:len(parts["data"])] = parts["data"]
    for location, kind, addend in parts["fixups"]:
        buffer, offset = (data, location & ~DATA_FLAG) if location & DATA_FLAG else (code, location)
        patch(buffer, offset, kind, data_address + addend)
    return code, data


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--libssl", required=True)
    parser.add_argument("--libhttp", required=True)
    parser.add_argument("--header", default=os.path.join(HERE, "..", "src", "xmb_493.h"))
    parser.add_argument("--out", required=True)
    # make app: a libssl build too big for the block (Full crypto, but for its classic release build) gets no image,
    # and the app gives the XMB the Lite build's of the same key exchange and level instead
    parser.add_argument("--skip-too-big", action="store_true",
                        help="when the code doesn't fit the block, say so, delete --out and succeed")
    arguments = parser.parse_args()
    defines, xmb_exports = read_header(arguments.header)
    try:
        image, layout = build(Module(arguments.libssl), Module(arguments.libhttp), defines, xmb_exports)
    except TooBig as too_big:
        if not arguments.skip_too_big:
            raise
        if os.path.exists(arguments.out):
            os.remove(arguments.out)
        print(f"{arguments.out}: none, {too_big.code}")
        return
    with open(arguments.out, "wb") as file:
        file.write(image)
    parts = parse(image)
    block_end = defines["XMB_BLOCK_END"]
    print(f"{arguments.out}: {len(image)} bytes; code {len(parts['code'])} of the block's "
          f"{block_end - defines['XMB_BLOCK_START']} ({block_end - layout['code_end']} spare), "
          f"data {layout['data_size']} ({len(parts['fixups'])} fixups), {len(parts['imports'])} imports, "
          f"{len(parts['exports'])} exports")


if __name__ == "__main__":
    main()
