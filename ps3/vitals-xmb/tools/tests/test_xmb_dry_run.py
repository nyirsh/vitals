"""xmb_dry_run.py: the console's in-place dry run read from its log, the last run's values only"""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import xmb_dry_run  # noqa: E402

LOG = """[vitals-boot] xmb: in place: vitals' data at 30120000
[vitals-boot] xmb: in place: data checksum (before imports) 11111111
[vitals-boot] xmb: in place: code checksum 22222222
[vitals-boot] xmb: in place: vitals' data at 30130000
[vitals-boot] xmb: in place: data checksum (before imports) 0157458A
[vitals-boot] xmb: in place: code checksum 672FE51F
"""


class LogTests(unittest.TestCase):
    def test_the_last_runs_values_are_read(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as file:
            file.write(LOG)
        try:
            self.assertEqual(xmb_dry_run.logged(file.name),
                             {"data_address": 0x30130000, "data_fnv1a": 0x0157458A, "code_fnv1a": 0x672FE51F})
        finally:
            Path(file.name).unlink()

    def test_the_last_scan_is_read(self):
        scan = """[vitals-boot] xmb: scan: this plugin at 01000000 (code 01100000), its data at 01000010; skipped
[vitals-boot] xmb: scan: e 006C0000=00559BDC
[vitals-boot] xmb: scan: this plugin at 02000000 (code 02100000), its data at 02000010; skipped
[vitals-boot] xmb: scan: e 006C0008=00559BE0 006C0010=006C2000
[vitals-boot] xmb: scan: h 30000000=00559C00
[vitals-boot] xmb: scan: done, 2 in vsh.elf's data, 1 elsewhere in 3 pages of 64 KB, 0 not logged
"""
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as file:
            file.write(scan)
        try:
            elf, rest, plugin, done = xmb_dry_run.scanned(file.name)
            self.assertEqual(elf, {0x6C0008: 0x559BE0, 0x6C0010: 0x6C2000})
            self.assertEqual(rest, {0x30000000: 0x559C00})
            self.assertEqual(plugin, [0x2000000, 0x2100000, 0x2000010])
            self.assertTrue(done.startswith("xmb: scan: done"))
        finally:
            Path(file.name).unlink()


if __name__ == "__main__":
    unittest.main()
