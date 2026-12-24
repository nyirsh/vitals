"""shared/tools/memory_check.py on made-up modules: what passes, what fails, and that its sizes of Sony's
modules are the ones the apps' Options show"""

import contextlib
import io
import os
import re
import struct
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(ROOT, "shared", "tools"))
import memory_check  # noqa: E402


def module(*sizes):
    """A 32-bit little-endian ELF whose loaded segments take sizes"""
    data = bytearray(0x34)
    data[:6] = b"\x7fELF\x01\x01"
    struct.pack_into("<I", data, 0x1C, 0x34)
    struct.pack_into("<HH", data, 0x2A, 0x20, len(sizes))
    for size in sizes:
        data += struct.pack("<8I", 1, 0, 0, 0, 0, size, 0, 0x10)
    return bytes(data)


def names(key):
    console = memory_check.CONSOLES[key]
    return {(name, crypto, level): console.build_name(name, crypto, level)
            for name in console.sony for _description, crypto, level in memory_check.builds(name)}


class MemoryCheck(unittest.TestCase):
    def run_check(self, key, sizes=None, missing=(), zipped=False):
        """(exit code, output), with every build of 1000 bytes but sizes' and without missing"""
        with tempfile.TemporaryDirectory() as folder:
            files = {path: module(*(sizes or {}).get(build, (1000,)))
                     for build, path in names(key).items() if build not in missing}
            target = os.path.join(folder, "app.vpk") if zipped else folder
            if zipped:
                with zipfile.ZipFile(target, "w") as archive:
                    for path, data in files.items():
                        archive.writestr(path, data)
            else:
                for path, data in files.items():
                    os.makedirs(os.path.dirname(os.path.join(folder, path)), exist_ok=True)
                    with open(os.path.join(folder, path), "wb") as file:
                        file.write(data)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = memory_check.main([key, "--modules", target])
            return code, output.getvalue()

    def test_names(self):
        self.assertEqual(names("psv")[("libssl", "-full-pq", 1)], "debug/1/libssl-full-pq.suprx")
        self.assertEqual(names("ps3")[("libssl", "-pq", 2)], "libssl-pq-debug2.sprx")
        self.assertEqual(names("psp")[("libhttp", "", 0)], "libhttp.prx")
        self.assertEqual(len(names("ps3")), 15)

    def test_smaller_passes(self):
        for key in memory_check.CONSOLES:
            code, output = self.run_check(key, zipped=key == "psv")
            self.assertEqual(code, 0, output)
            self.assertEqual(output.count("  PASS"), 2)

    def test_each_default_fails_alone(self):
        for key, console in memory_check.CONSOLES.items():
            for name, sony in console.sony.items():
                for size in (sony, sony + 1):
                    code, output = self.run_check(key, {(name, "", 0): (size,)})
                    self.assertEqual(code, 1, output)
                    self.assertEqual(output.count("  FAIL"), 1)
                    self.assertEqual(output.count("  PASS"), 1)
                    self.assertIn(f"FAIL {name}: the default build", output)

    def test_other_builds_are_only_reported(self):
        others = {build: (9000000,) for build in names("psp") if build[1:] != ("", 0)}
        code, output = self.run_check("psp", others)
        self.assertEqual(code, 0, output)
        self.assertEqual(output.count("9000000"), 13)

    def test_ps3_counts_whole_pages(self):
        # 7 pages and 1 byte, then 1 byte: 9 pages, more than Sony's 8, though fewer bytes
        code, output = self.run_check("ps3", {("libssl", "", 0): (7 * 0x10000 + 1, 1)})
        self.assertEqual(code, 1)
        self.assertIn(str(9 * 0x10000), output)
        code, _output = self.run_check("ps3", {("libssl", "", 0): (6 * 0x10000, 1)})
        self.assertEqual(code, 0)

    def test_missing_builds_fail(self):
        for build in (("libssl", "", 0), ("libssl", "-full", 2)):
            for zipped in (False, True):
                code, output = self.run_check("psv", missing=(build,), zipped=zipped)
                self.assertEqual(code, 1)
                self.assertIn("missing", output)

    def test_unreadable_build_and_no_build(self):
        self.assertEqual(self.run_check("psp", {("libhttp", "", 0): ()})[0], 1)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(memory_check.main(["ps3", "--modules", os.path.join(ROOT, "no-such-folder")]), 1)

    def test_sony_sizes_are_the_options(self):
        for key, source in (("psv", "psv/vitals-app/install.c"), ("ps3", "ps3/vitals-app/src/install.c"),
                            ("psp", "psp/vitals-app/install_psp.c")):
            with open(os.path.join(ROOT, source), encoding="utf-8") as file:
                body = file.read().split("long vitals_install_sony_module_memory(")[1]
            found = re.search(r"VITALS_MODULE_LIBSSL \? (\d+)(L \* 1024)? : (\d+)(L \* 1024)?;", body)
            shown = [int(found[i]) if found[i + 1] is None else int(found[i]) * 1024 for i in (1, 3)]
            sony = memory_check.CONSOLES[key].sony
            # To the KB, which the Options show and the Vita app keeps
            self.assertEqual([(size + 512) // 1024 for size in shown],
                             [(sony[name] + 512) // 1024 for name in ("libssl", "libhttp")], key)


if __name__ == "__main__":
    unittest.main()
