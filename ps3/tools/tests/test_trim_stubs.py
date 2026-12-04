"""trim_stubs.py's reading of nm and of PS3DK's stub lists, without the toolchain: nm's output is
made up, in the shape the PS3 toolchain's nm prints it"""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import trim_stubs  # noqa: E402

LIBLV2 = """\
/sdk/liblv2.a:thread_wrapper.o:                 U .TOC.
/sdk/liblv2.a:thread_wrapper.o:0000000000000000 D sysThreadCreate
/sdk/liblv2.a:thread_wrapper.o:                 U sysThreadCreateEx
/sdk/liblv2.a:process_wrapper.o:0000000000000000 D sysProcessExit
/sdk/liblv2.a:process_wrapper.o:                 U sysProcessExitEx
/sdk/liblv2.a:process_wrapper.o:                 w maybe
"""

YAML = """\
library: sysPrxForUser
archive_name: lv2
exports:
- name: sys_ppu_thread_create
  nid: '0x24a1ea07'
  aliases:
    - sysThreadCreateEx
  signature: ''
- name: sys_process_exit
  nid: '0xe6f2c1e7'
  aliases:
    - sysProcessExitEx
  signature: ''
- name: _sys_memcpy
  nid: '0x6bf66ea7'
  signature: ''
"""


def nm_printing(output):
    return mock.patch.object(trim_stubs.subprocess, "run",
                             return_value=subprocess.CompletedProcess([], 0, stdout=output))


class ArchiveMembersTests(unittest.TestCase):
    def test_defined_and_undefined_lines_name_the_same_member(self):
        # An undefined symbol's line has no address: "archive:member: U symbol"
        with nm_printing(LIBLV2):
            members = trim_stubs.archive_members("nm", "/sdk/liblv2.a")
        self.assertEqual(members["/sdk/liblv2.a:thread_wrapper.o"],
                         ({"sysThreadCreate"}, {".TOC.", "sysThreadCreateEx"}))
        # A weak reference pulls nothing in, and isn't a definition either
        self.assertEqual(members["/sdk/liblv2.a:process_wrapper.o"], ({"sysProcessExit"}, {"sysProcessExitEx"}))
        self.assertEqual(len(members), 2)


class FollowLibrariesTests(unittest.TestCase):
    def test_a_wrapper_the_code_calls_brings_the_stub_it_calls(self):
        with nm_printing(LIBLV2):
            symbols = trim_stubs.follow_libraries("nm", {"sysThreadCreate", "memcpy"}, {"main"}, ["/sdk/liblv2.a"])
        self.assertIn("sysThreadCreateEx", symbols)
        # A member nothing calls brings nothing
        self.assertNotIn("sysProcessExitEx", symbols)

    def test_what_the_inputs_define_is_not_looked_for(self):
        with nm_printing(LIBLV2):
            symbols = trim_stubs.follow_libraries("nm", {"sysThreadCreate"}, {"sysThreadCreate"}, ["/sdk/liblv2.a"])
        self.assertNotIn("sysThreadCreateEx", symbols)


class StubListTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.yaml = Path(directory.name) / "liblv2_stub.yaml"
        self.yaml.write_text(YAML)

    def entries(self):
        header, entries = trim_stubs.split_yaml(self.yaml)
        self.assertEqual(header[-1], "exports:")
        return {entry[0]: entry for entry in entries}

    def test_a_function_is_kept_by_its_name_or_an_alias(self):
        entries = self.entries()
        self.assertEqual(trim_stubs.aliases(entries["sys_ppu_thread_create"][1]), ["sysThreadCreateEx"])
        self.assertEqual(trim_stubs.aliases(entries["_sys_memcpy"][1]), [])
        self.assertTrue(trim_stubs.referenced(entries["sys_ppu_thread_create"], {"sysThreadCreateEx"}, {}))
        self.assertTrue(trim_stubs.referenced(entries["_sys_memcpy"], {"___sys_memcpy"}, {}))
        self.assertTrue(trim_stubs.referenced(entries["_sys_memcpy"], {"_sys_memcpy_stub"}, {}))
        self.assertFalse(trim_stubs.referenced(entries["sys_process_exit"], {"sysThreadCreateEx", "memcpy"}, {}))

    def test_a_renamed_descriptor_counts(self):
        # libnet's are renamed after nidgen (sdk/libnet/raw-symbols.txt)
        entries = self.entries()
        self.assertTrue(trim_stubs.referenced(entries["_sys_memcpy"], {"__ps3dk_raw__sys_memcpy"},
                                              {"_sys_memcpy": "__ps3dk_raw__sys_memcpy"}))


if __name__ == "__main__":
    unittest.main()
