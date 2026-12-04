"""xmb_493.h's in-place tables (vsh_ssl.py --header, from a dump of 4.93's vsh.elf that isn't in the
repository), checked against the header's own export tables: each call is a bl, from outside the
block, to the code of the export it names (or to the keep), within a branch's reach of anywhere in
the block; each export has its descriptor listed"""
from pathlib import Path
import re
import unittest

HEADER = Path(__file__).resolve().parents[2] / "src/xmb_493.h"
BRANCH_REACH = 1 << 25


def table(text, name, width):
    body = re.search(re.escape(name) + r"\[[^]]*\][^=]*= \{(.*?)\n\};", text, re.S)
    if body is None:
        raise AssertionError(f"no {name}")
    rows = re.findall(r"\{([^{}]*)\}", body.group(1))
    return [tuple(int(value.strip().rstrip("u"), 0) for value in row.split(","))[:width] for row in rows]


def bl_target(site, word):
    if word >> 26 != 18 or word & 3 != 1:
        return None
    displacement = word & 0x03FFFFFC
    return site + (displacement - 0x04000000 if displacement & 0x02000000 else displacement)


class InPlaceTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        text = HEADER.read_text(encoding="utf-8")
        cls.defines = {name: int(value, 0) for name, value in
                       re.findall(r"#define (XMB_\w+) (0x[0-9A-Fa-f]+|\d+)u", text)}
        # Exports, numbered as the tables number them: SSL-C's, then libhttp's
        cls.exports = table(text, "k_xmb_ssl", 5) + table(text, "k_xmb_http", 5)
        cls.calls = table(text, "k_xmb_calls", 3)
        cls.keep_calls = table(text, "k_xmb_keep_calls", 3)
        cls.descriptors = table(text, "k_xmb_descriptors", 2)
        cls.start, cls.end = cls.defines["XMB_BLOCK_START"], cls.defines["XMB_BLOCK_END"]

    def test_the_counts_are_the_tables(self):
        self.assertEqual(len(self.exports), self.defines["XMB_SSL_COUNT"] + self.defines["XMB_HTTP_COUNT"])
        self.assertEqual(len(self.calls), self.defines["XMB_CALL_COUNT"])
        self.assertEqual(len(self.keep_calls), self.defines["XMB_KEEP_CALL_COUNT"])
        self.assertEqual(len(self.descriptors), self.defines["XMB_DESCRIPTOR_COUNT"])
        # 4.93's: what vsh_ssl.py found
        self.assertEqual((len(self.exports), len(self.calls), len(self.keep_calls), len(self.descriptors)),
                         (315, 581, 1, 315))

    def test_every_export_is_in_the_block(self):
        for _library, _nid, _descriptor, code, _first in self.exports:
            self.assertTrue(self.start <= code < self.end, hex(code))
        self.assertTrue(self.start <= self.defines["XMB_KEEP"] < self.end)

    def test_each_call_is_a_bl_from_outside_to_its_export(self):
        for site, word, export in self.calls:
            self.assertFalse(self.start <= site < self.end, hex(site))
            self.assertEqual(bl_target(site, word), self.exports[export][3], hex(site))

    def test_each_keep_call_is_a_bl_from_outside_to_the_keep(self):
        for site, word, _unused in self.keep_calls:
            self.assertFalse(self.start <= site < self.end, hex(site))
            self.assertEqual(bl_target(site, word), self.defines["XMB_KEEP"], hex(site))

    def test_anywhere_in_the_block_is_in_reach_of_every_call(self):
        for site, _word, _export in self.calls + self.keep_calls:
            self.assertLess(max(abs(self.end - site), abs(site - self.start)), BRANCH_REACH, hex(site))

    def test_each_export_has_its_descriptor_and_no_other_is_listed_twice(self):
        listed = {address: export for address, export in self.descriptors}
        self.assertEqual(len(listed), len(self.descriptors))
        for index, (_library, _nid, descriptor, _code, _first) in enumerate(self.exports):
            self.assertEqual(listed.get(descriptor), index, hex(descriptor))


if __name__ == "__main__":
    unittest.main()
