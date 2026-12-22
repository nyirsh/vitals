"""shared/tools/module_memory.py on made-up headers: a 32-bit little-endian ELF (the PSP's), a 64-bit
big-endian one (the PS3's), each signed file around them (the PS3's and the Vita's), what it refuses,
and the table it writes"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import module_memory  # noqa: E402


def put(data, offset, value, size, big):
    data[offset:offset + size] = value.to_bytes(size, "big" if big else "little")


def elf(data, at, wide, big):
    """Two loaded segments of 0x1000 and 0x2345 bytes in memory, and one other"""
    data[at:at + 4] = b"\x7fELF"
    data[at + 4] = 2 if wide else 1
    data[at + 5] = 2 if big else 1
    phoff, entsize = (0x40, 0x38) if wide else (0x34, 0x20)
    put(data, at + (0x20 if wide else 0x1C), phoff, 8 if wide else 4, big)
    put(data, at + (0x36 if wide else 0x2A), entsize, 2, big)
    put(data, at + (0x38 if wide else 0x2C), 3, 2, big)
    for i, (kind, size) in enumerate([(1, 0x1000), (0x700000A4, 0x50000), (1, 0x2345)]):
        ph = at + phoff + i * entsize
        put(data, ph, kind, 4, big)
        put(data, ph + (0x28 if wide else 0x14), size, 8 if wide else 4, big)


def signed(version, big, elf_at, wide):
    data = bytearray(4096)
    data[:4] = b"SCE\0"
    put(data, 4, version, 4, big)
    self_header = 0x20 if big else 0x30
    put(data, self_header + 0x10, elf_at, 8, big)
    put(data, self_header + 0x18, elf_at + (0x40 if wide else 0x34), 8, big)
    elf(data, elf_at, wide, big)
    return bytes(data)


class ModuleMemoryTest(unittest.TestCase):
    def test_elf(self):
        for wide, big in [(False, False), (True, True)]:
            data = bytearray(4096)
            elf(data, 0, wide, big)
            self.assertEqual(module_memory.module_memory(bytes(data)), 0x3345)

    def test_signed(self):
        self.assertEqual(module_memory.module_memory(signed(2, True, 0x90, True)), 0x3345)
        self.assertEqual(module_memory.module_memory(signed(3, False, 0xA0, False)), 0x3345)

    def test_refused(self):
        data = bytearray(4096)
        data[:4] = b"~PSP"
        with self.assertRaises(ValueError):
            module_memory.module_memory(bytes(data))
        data = bytearray(4096)
        elf(data, 0, False, False)
        with self.assertRaises(ValueError):
            module_memory.module_memory(bytes(data[:0x50]))
        data = bytearray(signed(3, False, 0xA0, False))
        put(data, 4, 7, 4, False)
        with self.assertRaises(ValueError):
            module_memory.module_memory(bytes(data))

    def test_table(self):
        with tempfile.TemporaryDirectory() as folder:
            build = os.path.join(folder, "libssl.prx")
            data = bytearray(4096)
            elf(data, 0, False, False)
            with open(build, "wb") as f:
                f.write(data)
            out = os.path.join(folder, "table.h")
            self.assertEqual(module_memory.main(["--out", out, f"debug/1/libssl.suprx={build}"]), 0)
            with open(out) as f:
                text = f.read()
            self.assertIn('\t{"debug/1/libssl.suprx", 13125ul},\n', text)
            self.assertIn("static const VitalsModuleMemory app_module_memory[] = {", text)
            # Unchanged: left as it is
            before = os.stat(out).st_mtime_ns
            os.utime(out, ns=(before - 10**9, before - 10**9))
            module_memory.main(["--out", out, f"debug/1/libssl.suprx={build}"])
            self.assertEqual(os.stat(out).st_mtime_ns, before - 10**9)


if __name__ == "__main__":
    unittest.main()
