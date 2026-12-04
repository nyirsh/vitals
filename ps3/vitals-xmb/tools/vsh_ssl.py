#!/usr/bin/env python3
"""How the XMB (vsh.elf, decrypted) holds and uses its own copy of SSL-C, for patching it to vitals'
libssl:

    vitals-xmb/tools/vsh_ssl.py [--vsh ../dumps/ps3/4.93-cex/vsh/evilnat-cobra-8.5/vsh.elf] [--libssl ../dumps/ps3/4.93-cex/libssl.prx]
                                [--header FILE [--also ../dumps/ps3/4.92-cex/vsh/evilnat-cobra-8.5/vsh.elf ...]]

- the function starts (OPDs and bl targets) and the direct calls;
- SSL-C's bounds, found by matching libssl.prx's functions to vsh.elf's by their code with the
  addresses masked (the two are the same code, linked at other places);
- every call from outside SSL-C into it that isn't one of the 114 cellSsl exports, every pointer to
  an SSL-C function that code outside it loads, and every TOC slot (global) both use;
- which exports each part of the XMB calls.

--header writes the boot plugin's tables (vitals-xmb/src/xmb_493.h), for SSL-C's 114 functions and
libhttp's 201 (cellHttp and cellHttpUtil): each one's NID, descriptor, code address and first
instruction; and what the in-place write (vitals-xmb/src/xmb_in_place.c) checks and points
elsewhere: the block, its callers and its descriptors. Each --also XMB (4.92's by default) must give
the same tables but for the block's checksum: the header then lists every one's checksum, and the
in-place write takes any of them (the image goes over the whole block, so what differs inside it
doesn't matter)."""

import argparse
import bisect
import os
import struct
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "tools"))
import nids  # noqa: E402
from prx import Prx  # noqa: E402

# vsh.elf 4.93's export table entries (found from the library names' strings)
CELLSSL_NIDS, CELLSSL_ADDRESSES, CELLSSL_COUNT = 0x640F54, 0x64119C, 114
CELLHTTP_NIDS, CELLHTTP_ADDRESSES, CELLHTTP_COUNT = 0x640924, 0x640C78, 181
CELLHTTPUTIL_NIDS, CELLHTTPUTIL_ADDRESSES, CELLHTTPUTIL_COUNT = 0x640858, 0x6408C8, 20
# Where each library's code is: SSL-C, and the XMB's libhttp just before it
SSL_BOUNDS = (0x587600, 0x5D1854)
HTTP_BOUNDS = (0x559BDC, 0x587600)
DFORM = {14, 15, 24, 25, *range(32, 56), 58, 62}


class Vsh:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as file:
            self.data = file.read()
        phoff = struct.unpack_from(">Q", self.data, 0x20)[0]
        self.segments = []
        for i in range(struct.unpack_from(">H", self.data, 0x38)[0]):
            kind, _flags, offset, vaddr, _paddr, filesz, _memsz, _align = struct.unpack_from(
                ">IIQQQQQQ", self.data, phoff + 56 * i)
            if kind == 1 and filesz:
                self.segments.append((offset, vaddr, filesz))
        self.text = self.segments[0]
        # The TOC every cellSsl export's descriptor carries
        self.toc = self.u32(self.u32(CELLSSL_ADDRESSES) + 4)

    def offset(self, vaddr):
        for offset, start, size in self.segments:
            if start <= vaddr < start + size:
                return offset + vaddr - start
        return None

    def u32(self, vaddr):
        return struct.unpack_from(">I", self.data, self.offset(vaddr))[0]

    def code(self, start, end):
        base = self.offset(start)
        return [struct.unpack_from(">I", self.data, base + o)[0] for o in range(0, end - start, 4)]


def bl_target(at, word):
    if word >> 26 == 18 and word & 3 == 1:
        displacement = word & 0x03FFFFFC
        return at + (displacement - 0x04000000 if displacement & 0x02000000 else displacement)
    return None


def signature(words):
    """The code with what linking changes masked: branch targets, address halves, TOC offsets"""
    return tuple(w & 0xFC000003 if w >> 26 == 18 else w & 0xFFFF0000 if w >> 26 in DFORM else w for w in words)


def vsh_functions(vsh):
    offset, start, size = vsh.text
    starts, calls = set(), []
    for data_offset, _vaddr, data_size in vsh.segments[1:]:
        for o in range(0, data_size - 7, 4):
            address, toc = struct.unpack_from(">II", vsh.data, data_offset + o)
            if toc == vsh.toc and start <= address < start + size and address % 4 == 0:
                starts.add(address)
    for o in range(0, size, 4):
        at = start + o
        target = bl_target(at, struct.unpack_from(">I", vsh.data, offset + o)[0])
        if target is not None and start <= target < start + size:
            starts.add(target)
            calls.append((at, target))
    return sorted(starts), calls


def prx_signatures(path):
    prx = Prx(path)
    _name, _attributes, _version, toc, *_rest = prx.info()
    loaded = [s for s in prx.segments if s[0] == 1]
    _kind, text_offset, text_start, _paddr, text_size, _memsz = loaded[0]
    words = [struct.unpack_from(">I", prx.data, text_offset + o)[0] for o in range(0, text_size, 4)]
    starts = set()
    for _kind, offset, _vaddr, _paddr, size, _memsz in loaded[1:]:
        for o in range(0, size - 7, 4):
            address, entry_toc = struct.unpack_from(">II", prx.data, offset + o)
            if entry_toc == toc and text_start <= address < text_start + text_size:
                starts.add(address)
    for i, word in enumerate(words):
        target = bl_target(text_start + 4 * i, word)
        if target is not None and text_start <= target < text_start + text_size:
            starts.add(target)
    starts = sorted(starts)
    found = defaultdict(list)
    for i, a in enumerate(starts):
        b = starts[i + 1] if i + 1 < len(starts) else text_start + text_size
        found[signature(words[(a - text_start) // 4:(b - text_start) // 4])].append(a)
    return {s: a[0] for s, a in found.items() if len(a) == 1 and len(s) > 2}


def fnv1a(data):
    value = 0x811C9DC5
    for byte in data:
        value = ((value ^ byte) * 0x01000193) & 0xFFFFFFFF
    return value


def library_rows(vsh, libraries):
    """The table's rows for libraries: each function's library, NID, descriptor, code address and
    first instruction"""
    rows = []
    for index, (nids_at, addresses_at, count) in libraries:
        for i in range(count):
            nid = vsh.u32(nids_at + 4 * i)
            descriptor = vsh.u32(addresses_at + 4 * i)
            address = vsh.u32(descriptor)
            rows.append(f"\t{{{index}u, 0x{nid:08X}u, 0x{descriptor:08X}u, 0x{address:08X}u, 0x{vsh.u32(address):08X}u}},")
    return rows


def block_rows(vsh, starts, calls):
    """The in-place block (vitals-xmb/tools/xmb_image.py): libhttp and SSL-C, one run of code, and the
    one function of it the rest of the XMB calls directly rather than through an export (SSL-C's
    binary search), which the image keeps a copy of"""
    low, high = HTTP_BOUNDS[0], SSL_BOUNDS[1]
    exports = set()
    for nids_at, addresses_at, count in ((CELLSSL_NIDS, CELLSSL_ADDRESSES, CELLSSL_COUNT),
                                         (CELLHTTP_NIDS, CELLHTTP_ADDRESSES, CELLHTTP_COUNT),
                                         (CELLHTTPUTIL_NIDS, CELLHTTPUTIL_ADDRESSES, CELLHTTPUTIL_COUNT)):
        exports |= {vsh.u32(vsh.u32(addresses_at + 4 * i)) for i in range(count)}
    if not all(low <= e < high for e in exports):
        sys.exit("an export is outside the block")
    kept = sorted({target for source, target in calls
                   if low <= target < high and not low <= source < high and target not in exports})
    if len(kept) != 1:
        sys.exit(f"expected one block function called from outside, found {[hex(k) for k in kept]}")
    keep = kept[0]
    keep_size = starts[bisect.bisect_right(starts, keep)] - keep
    return low, high, fnv1a(vsh.data[vsh.offset(low):vsh.offset(high)]), keep, keep_size


def executable(vsh):
    """The code's own ranges, from the section headers: the text segment holds read-only data after
    it (from 0x637C08 on 4.93), where a word can read as a call that isn't one"""
    data = vsh.data
    shoff = struct.unpack_from(">Q", data, 0x28)[0]
    ranges = []
    for i in range(struct.unpack_from(">H", data, 0x3C)[0]):
        _name, _kind, flags, address, _offset, size, *_rest = struct.unpack_from(">IIQQQQIIQQ", data, shoff + 64 * i)
        if flags & 4 and size:  # SHF_EXECINSTR
            ranges.append((address, address + size))
    if not ranges:
        sys.exit("vsh.elf has no section headers to tell its code from its data")
    return ranges


def caller_rows(vsh, calls):
    """What the in-place loader points elsewhere once vitals' code is in the block: every call from
    outside the block into an export (to its island) or into the keep (to the image's copy of it),
    with the instruction there; and every function descriptor of an export in the XMB's data (to
    vitals' descriptor's code and TOC), the export tables' own and any other. Exports are numbered
    as k_xmb_ssl, then k_xmb_http list them"""
    low, high = HTTP_BOUNDS[0], SSL_BOUNDS[1]
    ranges = executable(vsh)
    code = lambda a: any(start <= a < end for start, end in ranges)  # noqa: E731
    index = {}
    for nids_at, addresses_at, count in ((CELLSSL_NIDS, CELLSSL_ADDRESSES, CELLSSL_COUNT),
                                         (CELLHTTP_NIDS, CELLHTTP_ADDRESSES, CELLHTTP_COUNT),
                                         (CELLHTTPUTIL_NIDS, CELLHTTPUTIL_ADDRESSES, CELLHTTPUTIL_COUNT)):
        for i in range(count):
            index.setdefault(vsh.u32(vsh.u32(addresses_at + 4 * i)), len(index))
    _low, _high, _sum, keep, _keep_size = block_rows(vsh, *vsh_functions(vsh))
    export_calls, keep_calls = [], []
    for source, target in calls:
        if low <= source < high or not code(source):
            continue
        if target in index:
            export_calls.append((source, vsh.u32(source), index[target]))
        elif target == keep:
            keep_calls.append((source, vsh.u32(source)))
    descriptors, keep_descriptors = [], []
    for data_offset, vaddr, size in vsh.segments[1:]:
        for o in range(0, size - 7, 4):
            address, toc = struct.unpack_from(">II", vsh.data, data_offset + o)
            if toc == vsh.toc and address in index:
                descriptors.append((vaddr + o, index[address]))
            elif toc == vsh.toc and address == keep:
                keep_descriptors.append(vaddr + o)
    # Every function of the block another library of the XMB's exports (its stdc exports the keep,
    # bsearch, to the plugins it loads) must be one of these: the plugins call it through its descriptor
    others = [(name, nid, hex(code)) for name, nid, descriptor, code in export_rows(vsh)
              if low <= code < high and code not in index and descriptor not in keep_descriptors]
    if others:
        sys.exit(f"the XMB exports functions of the block nothing here points elsewhere: {others}")
    return sorted(export_calls), sorted(keep_calls), sorted(descriptors), sorted(keep_descriptors)


def export_rows(vsh):
    """Every function the XMB exports to the modules it loads, from its export tables (.lib.ent,
    0x1C bytes each): (library, NID, descriptor, code)"""
    text_offset, text_start, text_size = vsh.segments[0]
    data = vsh.data
    rows = []
    for o in range(0, text_size - 0x1C, 4):
        at = text_offset + o
        if data[at] != 0x1C or data[at + 1] != 0:
            continue
        functions, variables = struct.unpack_from(">HH", data, at + 6)
        name, nids, addresses = struct.unpack_from(">III", data, at + 0x10)
        inside = lambda a: text_start <= a < text_start + text_size  # noqa: E731
        if not 0 < functions + variables < 2000 or not inside(nids) or not inside(addresses):
            continue
        label = data[vsh.offset(name):data.index(b"\0", vsh.offset(name))].decode(errors="replace") if name else ""
        for i in range(functions):
            descriptor = vsh.u32(addresses + 4 * i)
            try:
                code = vsh.u32(descriptor)
            except Exception:  # noqa: BLE001 - not a descriptor in the file
                continue
            rows.append((label, vsh.u32(nids + 4 * i), descriptor, code))
    return rows


# Where the header's block checksums go: the tables are compared without them
SUMS = "@BLOCK_SUMS@"


def header_text(vsh, starts, calls):
    """The header with SUMS in place of the block's checksums, and the block's checksum"""
    block_low, block_high, block_sum, keep, keep_size = block_rows(vsh, starts, calls)
    export_calls, keep_calls, descriptors, keep_descriptors = caller_rows(vsh, calls)
    http_count = CELLHTTP_COUNT + CELLHTTPUTIL_COUNT
    ssl_rows = library_rows(vsh, [(0, (CELLSSL_NIDS, CELLSSL_ADDRESSES, CELLSSL_COUNT))])
    http_rows = library_rows(vsh, [(1, (CELLHTTP_NIDS, CELLHTTP_ADDRESSES, CELLHTTP_COUNT)),
                                   (2, (CELLHTTPUTIL_NIDS, CELLHTTPUTIL_ADDRESSES, CELLHTTPUTIL_COUNT))])
    text = (f"""/* Generated by vitals-xmb/tools/vsh_ssl.py --header from 4.93's vsh.elf (checked against
 * 4.92's, which differs only inside the block); do not edit.
 * The XMB's own SSL-C and libhttp exports, in its export tables' order: each one's library (0
 * cellSsl, 1 cellHttp, 2 cellHttpUtil), NID, its descriptor and code in the XMB, and its first
 * instruction */

typedef struct XmbFunction {{
\tuint32_t library, nid, descriptor, code, first;
}} XmbFunction;

#define XMB_SSL_COUNT {CELLSSL_COUNT}u

static const XmbFunction k_xmb_ssl[XMB_SSL_COUNT] = {{
""" + "\n".join(ssl_rows) + f"""
}};

#define XMB_HTTP_COUNT {http_count}u

static const XmbFunction k_xmb_http[XMB_HTTP_COUNT] = {{
""" + "\n".join(http_rows) + f"""
}};

/* The in-place block: libhttp and SSL-C, one run of code the image (vitals-xmb/tools/xmb_image.py)
 * goes over once nothing calls it, with the FNV-1a checksum of what's there; and the one function of
 * it the rest of the XMB calls directly, which the image keeps a copy of */
#define XMB_BLOCK_START 0x{block_low:08X}u
#define XMB_BLOCK_END 0x{block_high:08X}u
{SUMS}
#define XMB_KEEP 0x{keep:08X}u
#define XMB_KEEP_SIZE {keep_size}u

/* What the in-place loader points elsewhere once vitals' code is in the block. Exports are numbered
 * as k_xmb_ssl, then k_xmb_http list them (0 to XMB_SSL_COUNT + XMB_HTTP_COUNT - 1).
 * Each call from outside the block into an export, with the instruction there (a bl), which goes to
 * that export's island; each call into the keep, which goes to the image's copy of it. Unused but by
 * the in-place loader, hence __attribute__((unused)) */
typedef struct XmbCall {{
\tuint32_t site, instruction, export;
}} XmbCall;

#define XMB_CALL_COUNT {len(export_calls)}u

static const XmbCall k_xmb_calls[XMB_CALL_COUNT] __attribute__((unused)) = {{
""" + "\n".join(f"\t{{0x{site:08X}u, 0x{word:08X}u, {export}u}}," for site, word, export in export_calls) + f"""
}};

#define XMB_KEEP_CALL_COUNT {len(keep_calls)}u

static const XmbCall k_xmb_keep_calls[XMB_KEEP_CALL_COUNT] __attribute__((unused)) = {{
""" + "\n".join(f"\t{{0x{site:08X}u, 0x{word:08X}u, 0u}}," for site, word in keep_calls) + f"""
}};

/* Each function descriptor of an export in the XMB's data (the export tables' and any other), which
 * gets vitals' descriptor's code and TOC */
typedef struct XmbDescriptor {{
\tuint32_t address, export;
}} XmbDescriptor;

#define XMB_DESCRIPTOR_COUNT {len(descriptors)}u

static const XmbDescriptor k_xmb_descriptors[XMB_DESCRIPTOR_COUNT] __attribute__((unused)) = {{
""" + "\n".join(f"\t{{0x{address:08X}u, {export}u}}," for address, export in descriptors) + f"""
}};

/* Each function descriptor of the keep in the XMB's data: the XMB exports it to the modules it loads
 * (stdc's bsearch), which call it through this; its code word goes to the image's copy of it */
#define XMB_KEEP_DESCRIPTOR_COUNT {len(keep_descriptors)}u

static const uint32_t k_xmb_keep_descriptors[XMB_KEEP_DESCRIPTOR_COUNT] __attribute__((unused)) = {{
""" + "\n".join(f"\t0x{address:08X}u," for address in keep_descriptors) + """
};
""")
    counts = (f"SSL-C {CELLSSL_COUNT} functions, libhttp {http_count}; in place: "
              f"{len(export_calls)} calls, {len(keep_calls)} to the keep, {len(descriptors)} descriptors, "
              f"{len(keep_descriptors)} of the keep")
    return text, block_sum, counts


def firmware_name(path):
    """4.92 for dumps/ps3/4.92-cex/vsh/<cfw>/vsh.elf, else the path"""
    parts = os.path.normpath(path).split(os.sep)
    named = [part[:-len("-cex")] for part in parts if part.endswith("-cex")]
    return named[-1] if named else path


def write_header(vsh, starts, calls, path, also):
    text, block_sum, counts = header_text(vsh, starts, calls)
    sums = [(firmware_name(vsh.path), block_sum)]
    for other_path in also:
        if not os.path.isfile(other_path):
            sys.exit(f"{other_path} is missing: the XMB the header is checked against (--also)")
        other = Vsh(other_path)
        other_starts, other_calls = vsh_functions(other)
        other_text, other_sum, _ = header_text(other, other_starts, other_calls)
        if other_text != text:
            line = next(i for i, (a, b) in enumerate(zip(text.splitlines(), other_text.splitlines())) if a != b) \
                if text.count("\n") == other_text.count("\n") else None
            sys.exit(f"{other_path}: its tables aren't {vsh.path}'s" + (f" (line {line + 1} of the header)" if line is not None else
                                                                   " (not the same number of lines)"))
        sums.append((firmware_name(other_path), other_sum))
    block = (f"#define XMB_BLOCK_FNV1A 0x{block_sum:08X}u\n"
             "/* The block's checksum on each XMB these tables are for, the first the one the image is made\n"
             " * against (" + ", ".join(name for name, _ in sums) + "): the in-place write takes any of them */\n"
             f"#define XMB_BLOCK_FNV1A_COUNT {len(sums)}u\n\n"
             "static const uint32_t k_xmb_block_fnv1a[XMB_BLOCK_FNV1A_COUNT] __attribute__((unused)) = {\n" +
             "".join(f"\t0x{value:08X}u, /* {name} */\n" for name, value in sums) + "};")
    with open(path, "w", encoding="utf-8") as file:
        file.write(text.replace(SUMS, block))
    print(f"{path}: {counts}; for " + ", ".join(f"{name} ({value:08X})" for name, value in sums))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    # The repository's dumps/ps3/4.93-cex (not committed: Sony's modules), the firmware the tables are
    # for, and the XMB from the custom firmware it was dumped on (vsh/<cfw>/)
    dumps = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))), "dumps", "ps3", "4.93-cex")
    parser.add_argument("--vsh", default=os.path.join(dumps, "vsh", "evilnat-cobra-8.5", "vsh.elf"))
    parser.add_argument("--libssl", default=os.path.join(dumps, "libssl.prx"))
    parser.add_argument("--header", help="write the boot plugin's tables of SSL-C's and libhttp's functions there")
    parser.add_argument("--also", action="append",
                        help="another firmware's XMB the header must fit too, but for the block's checksum "
                             "(default: 4.92's, dumps/ps3/4.92-cex/vsh/evilnat-cobra-8.5/vsh.elf)")
    arguments = parser.parse_args()
    vsh = Vsh(arguments.vsh)
    names = nids.load_names()
    starts, calls = vsh_functions(vsh)
    function_of = lambda a: starts[bisect.bisect_right(starts, a) - 1]  # noqa: E731
    end_of = lambda a: starts[bisect.bisect_right(starts, a)]  # noqa: E731
    exports = {}
    for i in range(CELLSSL_COUNT):
        nid = vsh.u32(CELLSSL_NIDS + 4 * i)
        exports[vsh.u32(vsh.u32(CELLSSL_ADDRESSES + 4 * i))] = names.get(nid, f"cellSsl_{nid:08X}")
    http = [vsh.u32(vsh.u32(CELLHTTP_ADDRESSES + 4 * i)) for i in range(CELLHTTP_COUNT)]
    print(f"vsh.elf: {len(starts)} functions, {len(calls)} calls, TOC {vsh.toc:#x}")
    if arguments.header:
        also = arguments.also if arguments.also is not None else [
            os.path.join(os.path.dirname(dumps), "4.92-cex", "vsh", "evilnat-cobra-8.5", "vsh.elf")]
        write_header(vsh, starts, calls, arguments.header, also)
        return

    # SSL-C: libssl.prx's functions found in vsh.elf; the dense run of them, from the first export
    known = prx_signatures(arguments.libssl)
    window = [a for a in starts if min(exports) - 0x40000 <= a < max(exports) + 0x40000]
    matched = sorted(a for a in window if signature(vsh.code(a, end_of(a))) in known)
    dense = [a for a in matched if min(exports) <= a <= max(exports) + 0x10000]
    low, high = min(exports), end_of(dense[-1])
    inside = lambda a: low <= a < high  # noqa: E731
    print(f"SSL-C: {low:#x}-{high:#x} ({(high - low) // 1024} KB), {sum(inside(a) for a in matched)} of its "
          f"functions matched to libssl.prx, all {sum(inside(a) for a in exports)} exports in it; "
          f"the XMB's libhttp: {min(http):#x}-{max(http):#x}")

    internal = defaultdict(set)
    for source, target in calls:
        if inside(target) and not inside(source) and target not in exports:
            internal[target].add(function_of(source))
    print(f"Calls from outside SSL-C to its non-exported functions: {len(internal)}")
    for target, sources in sorted(internal.items()):
        print(f"  {target:#x} <- {', '.join(hex(s) for s in sorted(sources))}")

    pointers, toc_users = {}, defaultdict(set)
    for data_offset, vaddr, size in vsh.segments[1:]:
        for o in range(0, size - 7, 4):
            address, toc = struct.unpack_from(">II", vsh.data, data_offset + o)
            if toc == vsh.toc and inside(address):
                pointers[vaddr + o] = address
    offset, start, size = vsh.text
    for o in range(0, size, 4):
        word = struct.unpack_from(">I", vsh.data, offset + o)[0]
        if (word >> 16) & 31 == 2 and word >> 26 in (14, 32, 58):
            displacement = word & (0xFFFC if word >> 26 == 58 else 0xFFFF)
            toc_users[vsh.toc + (displacement - 0x10000 if displacement & 0x8000 else displacement)].add(
                function_of(start + o))
    loaded = sorted({descriptor for slot, users in toc_users.items() for descriptor in pointers
                     if any(not inside(u) for u in users) and vsh.offset(slot) is not None
                     and vsh.u32(slot) == descriptor})
    print(f"Pointers to SSL-C functions that code outside it loads: {len(loaded)}")
    shared = sorted(slot for slot, users in toc_users.items()
                    if any(inside(u) for u in users) and any(not inside(u) for u in users))
    print(f"Globals (TOC slots) used both inside and outside SSL-C: {len(shared)}")
    for slot in shared:
        value = vsh.u32(slot) if vsh.offset(slot) is not None else None
        text = b""
        if value is not None and vsh.offset(value) is not None:
            text = vsh.data[vsh.offset(value):vsh.offset(value) + 48].replace(b"\0", b" ")
        print(f"  {slot:#x} = {value:#x}: {text!r}")

    print("The exports each part of the XMB calls (outside SSL-C):")
    by_area = defaultdict(Counter)
    for source, target in calls:
        if target in exports and not inside(source):
            area = "its libhttp" if min(http) - 0x8000 <= source < low else f"{function_of(source) >> 16 << 16:#08x}"
            by_area[area][exports[target]] += 1
    for area, counter in sorted(by_area.items(), key=lambda item: (item[0] != "its libhttp", item[0])):
        listed = ", ".join(sorted(counter)) if area != "its libhttp" else f"{len(counter)} functions"
        print(f"  {area}: {sum(counter.values())} calls: {listed}")


if __name__ == "__main__":
    main()
