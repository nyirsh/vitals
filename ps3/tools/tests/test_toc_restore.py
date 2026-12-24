"""toc_restore.py's rewriting of the calls to import stubs, on made-up code"""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import toc_restore  # noqa: E402
from toc_restore import NOP, RESTORE_TOC  # noqa: E402

START = 0x1000
OTHER = 0x7C7B1B78  # mr r27,r3


def code(*words):
    return bytearray(struct.pack(f">{len(words)}I", *words))


def words(data):
    return list(struct.unpack(f">{len(data) // 4}I", data))


def branch(at, to, link=True):
    return 0x48000000 | (to - at) & 0x3FFFFFC | link


class RestoreAfterCallsTests(unittest.TestCase):
    def test_the_nop_after_a_call_to_an_import_becomes_the_restore(self):
        data = code(branch(0x1000, 0x2000), NOP, OTHER, branch(0x100C, 0x800), NOP)
        self.assertEqual(toc_restore.restore_after_calls(data, START, {0x2000, 0x800}), 2)
        self.assertEqual(words(data)[1::3], [RESTORE_TOC, RESTORE_TOC])
        self.assertEqual(words(data)[2], OTHER)

    def test_other_calls_are_left_alone(self):
        data = code(branch(0x1000, 0x2004), NOP)
        before = bytes(data)
        self.assertEqual(toc_restore.restore_after_calls(data, START, {0x2000}), 0)
        self.assertEqual(data, before)

    def test_a_second_run_changes_nothing(self):
        data = code(branch(0x1000, 0x2000), NOP)
        toc_restore.restore_after_calls(data, START, {0x2000})
        before = bytes(data)
        self.assertEqual(toc_restore.restore_after_calls(data, START, {0x2000}), 1)
        self.assertEqual(data, before)

    def test_calls_that_cannot_restore_the_toc_are_refused(self):
        for bad in (code(branch(0x1000, 0x2000), OTHER), code(branch(0x1000, 0x2000)),
                    code(branch(0x1000, 0x2000, link=False), NOP)):
            with self.assertRaises(ValueError):
                toc_restore.restore_after_calls(bad, START, {0x2000})


class StubTests(unittest.TestCase):
    TAIL = [0x90410028, 0x3D800001, 0x818C6000, 0x800C0000, 0x804C0004, 0x7C0903A6, 0x4E800420]
    WRAPPING = [0x7C0802A6, 0x90010018, 0x90410028, 0x3D800001, 0x818C7A60, 0x800C0000, 0x804C0004]

    def test_only_a_stub_that_jumps_leaves_the_restore_to_its_caller(self):
        self.assertTrue(toc_restore.leaves_restore_to_caller(self.TAIL))
        self.assertFalse(toc_restore.leaves_restore_to_caller(self.WRAPPING))


if __name__ == "__main__":
    unittest.main()
