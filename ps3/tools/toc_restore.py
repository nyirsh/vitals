#!/usr/bin/env python3
"""Gives each call to an import its TOC restore, in place, before the PRX is signed:

    tools/toc_restore.py <module.prx>

PS3DK's import stubs (since its 45106cb6) save the caller's TOC (stw r2,40(r1)) and jump to the import,
which returns straight to the caller with its own TOC still in r2. The caller has to load its own back,
where the compiler leaves a nop after the call: PS3DK's sprxlinker writes that for apps, but nothing does
for modules. Older stubs restore r2 themselves; a module with those is left as it is."""

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from prx import Prx  # noqa: E402

SAVE_TOC = 0x90410028  # stw r2,40(r1)
RESTORE_TOC = 0x80410028  # lwz r2,40(r1)
NOP = 0x60000000
BCTR = 0x4E800420
STUB_WORDS = 7


def leaves_restore_to_caller(words):
    """Whether an import stub's code saves the TOC and jumps to the import, rather than calling it"""
    return words[0] == SAVE_TOC and BCTR in words


def restore_after_calls(code, start, stubs):
    """Writes the restore after every call in the code (a bytearray, loaded at start) to one of the
    stubs' addresses; returns how many calls there are. ValueError for a call that can't have one"""
    calls = 0
    for at in range(0, len(code) - 3, 4):
        word = struct.unpack_from(">I", code, at)[0]
        # b and bl, relative
        if word >> 26 != 18 or word & 2:
            continue
        displacement = word & 0x3FFFFFC
        displacement -= (displacement & 0x2000000) << 1
        if start + at + displacement not in stubs:
            continue
        if not word & 1:
            raise ValueError(f"the jump at {start + at:#x} to an import never comes back to restore the TOC")
        after = struct.unpack_from(">I", code, at + 4)[0] if at + 8 <= len(code) else None
        if after not in (NOP, RESTORE_TOC):
            raise ValueError(f"the call at {start + at:#x} to an import has no nop after it for the TOC's restore")
        struct.pack_into(">I", code, at + 4, RESTORE_TOC)
        calls += 1
    return calls


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    path = sys.argv[1]
    prx = Prx(path)
    stubs = {stub for _library, entries in prx.imports() for _nid, stub in entries
             if leaves_restore_to_caller([prx.u32(stub + 4 * i) for i in range(STUB_WORDS)])}
    # The code is all in the first segment (cmake/vitals-prx.ld)
    _kind, offset, start, _paddr, size, _memsz = prx.segments[0]
    code = bytearray(prx.data[offset:offset + size])
    try:
        calls = restore_after_calls(code, start, stubs)
    except ValueError as error:
        sys.exit(f"{path}: {error}")
    if calls:
        with open(path, "wb") as file:
            file.write(prx.data[:offset] + code + prx.data[offset + size:])
    print(f"{path}: the TOC restored after {calls} calls to imports")


if __name__ == "__main__":
    main()
