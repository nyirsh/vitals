"""xmb_image.py: the image vitals' libssl and libhttp make for the XMB's own code. Its arithmetic on
its own; the rest against the built modules (make ssl http), skipped without them: the image, once
its data is placed, is the two modules as the system's loader would load them at those addresses"""
from pathlib import Path
import struct
import sys
import unittest

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import xmb_image as x  # noqa: E402

PS3 = TOOLS.parents[1]
LIBSSL = PS3 / "build/vitals-ssl/libssl.prx"
LIBHTTP = PS3 / "build/vitals-http/libhttp.prx"
HEADER = PS3 / "vitals-xmb/src/xmb_493.h"
DATA_ADDRESS = 0x30120000  # where a 64 KB page could be


class ArithmeticTests(unittest.TestCase):
    def test_high_adjusted_half_carries_the_low_halfs_sign(self):
        # addi sign-extends its 16 bits: an address whose low half is 0x8000 or more needs one more
        # in the high half
        self.assertEqual(x.half(x.ADDR16_HA, 0x12348000), 0x1235)
        self.assertEqual(x.half(x.ADDR16_HA, 0x12347FFF), 0x1234)
        self.assertEqual(x.half(x.ADDR16_HI, 0x12348000), 0x1234)
        self.assertEqual(x.half(x.ADDR16_LO, 0x12348000), 0x8000)

    def test_a_16_bit_patch_writes_the_halfword_it_points_at(self):
        # As ELF's: the offset is the low half's, 2 past the instruction
        buffer = bytearray(struct.pack(">I", 0x3D600000))  # lis r11, 0
        x.patch(buffer, 2, x.ADDR16_HA, 0x0055FFFF)
        self.assertEqual(struct.unpack(">I", buffer)[0], 0x3D600056)

    def test_align_keeps_a_segments_place_in_its_alignment(self):
        self.assertEqual(x.align(0x559BDC, 8), 0x559BE0)
        self.assertEqual(x.align(0x100, 16, 0x70 % 16), 0x100)
        self.assertEqual(x.align(0x101, 16, 4), 0x104)
        self.assertEqual(x.align(0x105, 16, 4), 0x114)

    def test_the_islands_instructions(self):
        self.assertEqual(x.lis(11, 0x1234), 0x3D601234)
        self.assertEqual(x.ori(11, 0x5678), 0x616B5678)
        self.assertEqual(x.lis(12, 0x55), 0x3D800055)
        self.assertEqual(x.ori(12, 0x559BDC), 0x618C9BDC)


@unittest.skipUnless(LIBSSL.exists() and LIBHTTP.exists(), "make ssl http first")
class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.libssl, cls.libhttp = x.Module(str(LIBSSL)), x.Module(str(LIBHTTP))
        cls.defines, cls.xmb_exports = x.read_header(str(HEADER))
        cls.image, cls.layout = x.build(cls.libssl, cls.libhttp, cls.defines, cls.xmb_exports)
        cls.parts = x.parse(cls.image)
        cls.code, cls.data = x.load(cls.image, DATA_ADDRESS)
        cls.start = cls.defines["XMB_BLOCK_START"]

    def word(self, buffer, offset):
        return struct.unpack_from(">I", buffer, offset)[0]

    def code_word(self, address):
        return self.word(self.code, address - self.start)

    def data_word(self, address):
        return self.word(self.data, address - DATA_ADDRESS)

    def test_relocating_a_module_where_it_was_linked_changes_nothing(self):
        # The relocations are read right: at the addresses the file was linked for, they write
        # what's already there
        for module in (self.libssl, self.libhttp):
            ((text, data),) = x.relocate([module], [module.text_vaddr], [module.data_vaddr])
            self.assertEqual(text, module.text, module.path)
            self.assertEqual(data, module.data, module.path)

    def test_the_header_reads_the_xmbs_315_exports(self):
        self.assertEqual(len(self.xmb_exports), 315)
        self.assertEqual([library for library, _nid in self.xmb_exports].count(0), 114)

    def test_the_code_fits_the_block_after_libssl_and_libhttp(self):
        self.assertEqual(self.parts["block_start"], self.start)
        self.assertLessEqual(self.start + len(self.parts["code"]), self.defines["XMB_BLOCK_END"])
        bases = self.layout["code_bases"]
        self.assertGreaterEqual(bases[0], self.start)
        self.assertGreaterEqual(bases[1], bases[0] + self.libssl.text_size)
        # The keep is left for the loader, zeroed: no code of Sony's in the image
        keep = self.parts["keep"] - self.start
        self.assertEqual(self.parts["keep_size"], self.defines["XMB_KEEP_SIZE"])
        self.assertEqual(self.parts["code"][keep:keep + self.parts["keep_size"]], bytes(self.parts["keep_size"]))

    def test_once_loaded_it_is_the_modules_as_the_systems_loader_loads_them(self):
        # Every byte of each module's code and data is what the system's loader would make of it at
        # these addresses, but for the import slots: the system's left for the loader (0), libhttp's
        # cellSsl ones set to libssl's own functions
        bases, offsets = self.layout["code_bases"], self.layout["data_offsets"]
        reference = x.relocate([self.libssl, self.libhttp], bases, [DATA_ADDRESS + o for o in offsets])
        slots = {}
        ssl_exports = self.libssl.exports()["cellSsl"]
        for module, offset in zip((self.libssl, self.libhttp), offsets):
            for library, entries in module.imports().items():
                for nid, slot in entries:
                    expected = 0
                    if library == "cellSsl":
                        expected = DATA_ADDRESS + offsets[0] + self.libssl.data_vaddr_offset(ssl_exports[nid])
                    slots[offset + slot] = expected
        for module, base, offset, (text, data) in zip((self.libssl, self.libhttp), bases, offsets, reference):
            self.assertEqual(self.code[base - self.start:base - self.start + len(text)], text, module.path)
            loaded = bytearray(self.data[offset:offset + module.data_size])
            for slot, value in slots.items():
                if offset <= slot < offset + module.data_size:
                    self.assertEqual(self.word(loaded, slot - offset), value, f"slot {slot:#x}")
                    struct.pack_into(">I", loaded, slot - offset, self.word(data, slot - offset))
            self.assertEqual(loaded[:len(data)], data, module.path)
            self.assertEqual(loaded[len(data):], bytes(module.data_size - len(data)), module.path)

    def test_the_imports_are_the_systems_libraries_only(self):
        libraries = {library for _slot, library, _nid in self.parts["imports"]}
        self.assertLessEqual(libraries, {0, 1, 2})
        expected = sum(len(entries) for module in (self.libssl, self.libhttp)
                       for library, entries in module.imports().items() if library != "cellSsl")
        self.assertEqual(len(self.parts["imports"]), expected)

    def test_each_export_island_calls_vitals_function_for_that_nid_through_the_bridge(self):
        bridge = self.parts["bridge"]
        self.assertEqual(self.code_word(bridge), x.BRIDGE[0])
        modules = {0: self.libssl, 1: self.libhttp, 2: self.libhttp}
        for (library, nid), (row_library, row_nid, descriptor, island) in zip(self.xmb_exports, self.parts["exports"]):
            self.assertEqual((library, nid), (row_library, row_nid))
            words = [self.code_word(island + 4 * i) for i in range(x.ISLAND_WORDS)]
            r11 = (words[0] & 0xFFFF) << 16 | words[1] & 0xFFFF
            r12 = (words[2] & 0xFFFF) << 16 | words[3] & 0xFFFF
            self.assertEqual(r11, DATA_ADDRESS + descriptor)
            self.assertEqual(r12, bridge)
            self.assertEqual(words[4:], [x.MTCTR_R12, x.BCTR])
            # The descriptor is that NID's function: the module's own export of it, relocated
            module = modules[library]
            name = x.EXPORT_LIBRARIES[library]
            linked = module.exports()[name][nid]
            base = self.layout["code_bases"][0 if library == 0 else 1]
            code_address = self.data_word(DATA_ADDRESS + descriptor)
            linked_code = struct.unpack_from(">I", module.data, module.data_vaddr_offset(linked))[0]
            self.assertEqual(code_address, base + linked_code - module.text_vaddr)

    def test_the_starts_are_each_modules_module_start(self):
        self.assertEqual(len(self.parts["starts"]), 2)
        for start, base, module in zip(self.parts["starts"], self.layout["code_bases"], (self.libssl, self.libhttp)):
            code_address = self.data_word(DATA_ADDRESS + start)
            self.assertTrue(base <= code_address < base + module.text_size)

    def test_a_damaged_image_is_refused(self):
        damaged = bytearray(self.image)
        damaged[len(damaged) // 2] ^= 1
        with self.assertRaises(ValueError):
            x.parse(bytes(damaged))


if __name__ == "__main__":
    unittest.main()
