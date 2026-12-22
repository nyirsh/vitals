"""The emulators' installers (shared/installer, vita3k/, rpcs3/), built around made-up modules and run
as a user would, on made-up emulator folders under a home of their own: installing, the Options,
updating, uninstalling and what they refuse. Windows' PowerShell runs too where pwsh is"""
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPOSITORY = Path(__file__).resolve().parent.parent.parent
VERSION = (REPOSITORY / "VERSION").read_text(encoding="utf-8").strip()


def load(emulator):
    spec = importlib.util.spec_from_file_location(f"{emulator}_installers", REPOSITORY / emulator / "make_installers.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Case:
    """One emulator's installers, and a made-up folder of it"""

    def __init__(self, name, title, extension, sony_head, external, vitals, values):
        self.name, self.title, self.extension, self.sony_head = name, title, extension, sony_head
        self.external, self.vitals, self.values = external, vitals, values
        self.make = load(name)

    def build(self, out):
        certs = REPOSITORY / "shared/assets/mozilla-certs.pem"
        files = [(f"{module}{suffix}.{self.extension}", b"SCE\0\0\0\0\0" + self.make.SIGNATURE + f"{module}{suffix}".encode())
                 for module, suffix in self.make.installers.BUILDS]
        files += [("cacert.pem", certs.read_bytes()), ("redirects.txt", b"# example\n"), ("CHANGELOG.md", b"changes\n"),
                  ("CREDITS.md", b"credits\n"), ("THIRD_PARTY_NOTICES.md", b"notices\n")]
        # The bundle's first certificate, as one Sony's list has too
        first = re.search(rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n", certs.read_bytes(), re.S).group()
        files.append(("sony-certs.pem", first))
        self.make.installers.write(REPOSITORY / self.name, self.title, files, out, self.values(self.make))

    def folder(self, root):
        for module in ("libssl", "libhttp"):
            path = root / self.external / f"{module}.{self.extension}"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self.sony(module))
        (root / "ux0").mkdir(exist_ok=True)
        return root

    def sony(self, module):
        return b"SCE\0\0\0\0\0" + self.sony_head + b"Sony's " + module.encode()


CASES = (
    Case("vita3k", "Vita3K", "suprx", b"\1\0", "vs0/sys/external", "ux0/data/vitals", lambda make: {}),
    Case("rpcs3", "RPCS3", "sprx", b"\0\x1c", "dev_flash/sys/external", "dev_hdd0/vitals",
         lambda make: {"SONY_CAS": make.sony_cas()}),
)


class Installers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.built = tempfile.TemporaryDirectory()
        output = sys.stdout
        with open(os.devnull, "w", encoding="utf-8") as quiet:
            sys.stdout = quiet
            try:
                for case in CASES:
                    case.build(Path(cls.built.name))
            finally:
                sys.stdout = output

    @classmethod
    def tearDownClass(cls):
        cls.built.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        tools = self.root / "tools"
        tools.mkdir()
        # Whether the emulator runs is the test's to say, not this machine's
        pgrep = tools / "pgrep"
        pgrep.write_text('#!/bin/sh\n[ -n "${RUNNING:-}" ]\n', encoding="utf-8")
        pgrep.chmod(0o755)
        (self.root / "tmp").mkdir()
        self.environment = {**os.environ, "HOME": str(self.root / "home"), "TMPDIR": str(self.root / "tmp"),
                            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}"}
        for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "RUNNING"):
            self.environment.pop(name, None)

    def shell(self, case, *arguments, answers="", code=0, **environment):
        script = Path(self.built.name) / f"{case.name}-linux-install.sh"
        done = subprocess.run(["bash", str(script), *arguments], input=answers, capture_output=True, text=True,
                              env={**self.environment, **environment}, check=False)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        self.assertEqual(list((self.root / "tmp").iterdir()), [], "left in the temporary folder")
        return done.stdout + done.stderr

    def check(self, case, folder, **builds):
        for module, build in builds.items():
            data = (folder / case.external / f"{module}.{case.extension}").read_bytes()
            wanted = case.sony(module) if build == "sony" else b"SCE\0\0\0\0\0" + case.make.SIGNATURE + build.encode()
            self.assertEqual(data, wanted)

    def test_install_options_uninstall(self):
        for case in CASES:
            with self.subTest(case.name):
                folder = case.folder(self.root / case.name)
                where = (f"--{case.name}", str(folder))
                vitals = folder / case.vitals
                self.assertIn("not installed", self.shell(case, "status", *where))
                self.assertIn(f"vitals {VERSION} installed", self.shell(case, "install", *where))
                self.check(case, folder, libssl="libssl", libhttp="libhttp")
                bundle = (vitals / "system/mozilla-certs.pem").read_text(encoding="utf-8")
                self.assertGreater(bundle.count("BEGIN CERTIFICATE"), 100)
                (vitals / "redirects.txt").write_text("mine\n", encoding="utf-8")
                self.assertIn(f"vitals {VERSION} reinstalled", self.shell(case, "install", *where))
                # Post-quantum, Full and basic debug, then TLS off
                self.shell(case, *where, answers="4\n5\n4\n3\n1\n0\n0\n")
                self.check(case, folder, libssl="sony", libhttp="libhttp-debug1")
                output = self.shell(case, "status", *where)
                self.assertIn("Off (Sony TLS)", output)
                self.assertIn("Crypto: Full, key exchange: Post-quantum", output)
                self.shell(case, *where, answers="4\n1\n0\n0\n")
                self.check(case, folder, libssl="libssl-full-pq-debug1", libhttp="libhttp-debug1")
                (vitals / "system/installed.txt").write_text("version=1.0\n", encoding="utf-8")
                self.assertIn(f"Update: replaces vitals 1.0 with {VERSION}", self.shell(case, *where, answers="0\n"))
                self.assertIn(f"vitals 1.0 replaced with {VERSION}", self.shell(case, "install", *where))
                self.assertIn("vitals uninstalled", self.shell(case, "uninstall", *where))
                self.check(case, folder, libssl="sony", libhttp="sony")
                left = [path.relative_to(vitals).as_posix() for path in vitals.rglob("*") if path.is_file()]
                self.assertEqual(left, ["redirects.txt"])

    def test_refusals(self):
        for case in CASES:
            with self.subTest(case.name):
                self.assertIn("wasn't found", self.shell(case, "status", code=1))
                self.assertIn("isn't", self.shell(case, "status", f"--{case.name}={self.root}/none", code=1))
                self.assertIn("unknown argument", self.shell(case, "--else", code=2))
                folder = case.folder(self.root / case.name)
                where = (f"--{case.name}", str(folder))
                self.assertIn("is running", self.shell(case, "install", *where, code=1, RUNNING="1"))
                self.check(case, folder, libssl="sony", libhttp="sony")
                # vitals' modules there without Sony's kept
                self.shell(case, "install", *where)
                shutil.rmtree(folder / case.vitals)
                self.assertIn("reinstall the firmware", self.shell(case, "install", *where, code=1))

    def test_help_is_the_comment_only(self):
        for case in CASES:
            with self.subTest(case.name):
                lines = self.shell(case, "--help").splitlines()
                self.assertTrue(all(line.startswith("#") for line in lines))
                self.assertIn(f"--{case.name} <folder>", "\n".join(lines))

    def test_not_fake_signed(self):
        for case in CASES:
            module = self.root / f"libssl.{case.extension}"
            module.write_bytes(case.sony("libssl"))
            with self.assertRaises(SystemExit):
                case.make.installers.read([(module.name, module)], case.make.SIGNATURE, "")

    def test_windows_names(self):
        """PowerShell's names ignore case: a local $version once emptied $Version, so what was
        installed had no version. No setting may be assigned again, whatever its case"""
        for case in CASES:
            text = (Path(self.built.name) / f"{case.name}-windows-install.bat").read_bytes().decode("utf-8")
            self.assertEqual(text.count("\n"), text.count("\r\n"))
            text = text[:text.index("__VITALS_PAYLOAD__")]
            settings = {name.lower() for name in re.findall(r"^\$(\w+) = ", text, re.M)}
            self.assertIn("release", settings)
            inside = re.findall(r"^[ \t]+.*?\$(\w+) \+?= ", text, re.M) + re.findall(r"\[\w+(?:\[\])?\]\$(\w+)", text)
            # Main takes $Arguments as its own $arguments
            self.assertEqual({name.lower() for name in inside} & settings, {"arguments"})

    @unittest.skipUnless(shutil.which("pwsh"), "no pwsh here")
    def test_windows(self):
        for case in CASES:
            with self.subTest(case.name):
                folder = case.folder(self.root / case.name)
                script = Path(self.built.name) / f"{case.name}-windows-install.bat"
                command = re.search(r'-Command "(.*)"', script.read_text(encoding="utf-8")).group(1)

                def run(action):
                    done = subprocess.run(["pwsh", "-NoProfile", "-Command", command], capture_output=True, text=True, check=False,
                                          env={**self.environment, "APPDATA": str(self.root), "VITALS_SELF": str(script),
                                               "VITALS_ARGS": f'{action} -{case.name} "{folder}"'})
                    self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                    return done.stdout

                self.assertIn(f"vitals {VERSION} installed", run("install"))
                self.check(case, folder, libssl="libssl", libhttp="libhttp")
                self.assertIn(f"{VERSION} installed, debug output Off", run("status"))
                run("uninstall")
                self.check(case, folder, libssl="sony", libhttp="sony")


if __name__ == "__main__":
    unittest.main()
