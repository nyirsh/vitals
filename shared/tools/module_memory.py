#!/usr/bin/env python3
"""How much memory each of an app's module builds takes once loaded, as a C table for the app's
Options (shared/app/module_memory.h): the sum of the module's loaded segments' sizes in memory,
read from its headers, which stay in the clear in a signed module.

    module_memory.py --out module_memory_table.h NAME=PATH...

NAME is how the app looks the build up ("libssl-pq-debug1.sprx", "debug/1/libssl-pq.suprx"), PATH
the build. Reads:
  - an ELF, 32 or 64-bit, either byte order (a PSP .prx, a PS3 .prx)
  - a SCE signed file: a PS3 .sprx (version 2, big-endian) or a Vita .suprx (version 3,
    little-endian, its SELF header 16 bytes further on), from the ELF and program headers it keeps
The table is written only when it changes, so the app isn't rebuilt for nothing."""

import argparse
import os
import sys

PT_LOAD = 1


def field(data, offset, size, big):
    return int.from_bytes(data[offset:offset + size], "big" if big else "little")


def elf_memory(data, elf, phdrs=None, page=1):
    """The ELF header at elf, its program headers at phdrs (the ELF's own e_phoff when None); each
    segment counted in whole pages of page bytes"""
    if data[elf:elf + 4] != b"\x7fELF" or elf + 0x40 > len(data):
        raise ValueError("no ELF header")
    wide, big = data[elf + 4] == 2, data[elf + 5] == 2
    if data[elf + 4] not in (1, 2) or data[elf + 5] not in (1, 2):
        raise ValueError("an ELF of an unknown class or byte order")
    phoff = field(data, elf + 0x20, 8, big) if wide else field(data, elf + 0x1C, 4, big)
    entsize = field(data, elf + (0x36 if wide else 0x2A), 2, big)
    count = field(data, elf + (0x38 if wide else 0x2C), 2, big)
    start = phdrs if phdrs is not None else elf + phoff
    if entsize < (0x38 if wide else 0x20) or count == 0 or start + count * entsize > len(data):
        raise ValueError("no program headers")
    total = 0
    for i in range(count):
        ph = start + i * entsize
        if field(data, ph, 4, big) == PT_LOAD:
            size = field(data, ph + 0x28, 8, big) if wide else field(data, ph + 0x14, 4, big)
            total += (size + page - 1) // page * page
    if total == 0:
        raise ValueError("nothing loaded")
    return total


def module_memory(data, page=1):
    """How much memory the module in data takes once loaded, each segment in whole pages of page bytes"""
    if data[:4] == b"\x7fELF":
        return elf_memory(data, 0, page=page)
    if data[:4] == b"SCE\0":
        big = field(data, 4, 4, True) == 2
        if not big and field(data, 4, 4, False) != 3:
            raise ValueError("a signed file of an unknown version")
        self_header = 0x20 if big else 0x30
        elf = field(data, self_header + 0x10, 8, big)
        phdrs = field(data, self_header + 0x18, 8, big)
        return elf_memory(data, elf, phdrs, page)
    raise ValueError("neither an ELF nor a signed module")


def table(entries):
    lines = ["/* Made by shared/tools/module_memory.py: how much memory each of the app's builds of its",
             " * modules takes once loaded */",
             "static const VitalsModuleMemory app_module_memory[] = {"]
    for name, path in entries:
        with open(path, "rb") as f:
            try:
                memory = module_memory(f.read(1 << 16))
            except ValueError as e:
                raise SystemExit(f"{path}: {e}")
        lines.append(f'\t{{"{name}", {memory}ul}},')
    lines.append("};")
    return "\n".join(lines) + "\n"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True)
    parser.add_argument("entries", nargs="+", metavar="NAME=PATH")
    args = parser.parse_args(argv)
    entries = []
    for entry in args.entries:
        name, separator, path = entry.partition("=")
        if not separator or not name or not path:
            parser.error(f"{entry}: not NAME=PATH")
        entries.append((name, path))
    text = table(entries)
    if os.path.exists(args.out):
        with open(args.out) as f:
            if f.read() == text:
                return 0
    with open(args.out, "w") as f:
        f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
