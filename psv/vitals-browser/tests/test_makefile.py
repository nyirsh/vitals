"""The browser provider's Makefile always passes its full configuration, so a stale CMake cache cannot change a build,
and the root Makefile's options reach it."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
# Every component builds into build/ at the repository root
BUILD = ROOT / "build"


def dry_run(directory, *arguments):
    return subprocess.run(["make", "-n", "-C", str(directory), *arguments],
                          check=True, capture_output=True, text=True).stdout


@unittest.skipUnless(shutil.which("make"), "make is required")
class BrowserMakefileTests(unittest.TestCase):
    def test_providers_pass_release_defaults(self):
        output = dry_run(ROOT / "vitals-browser")
        self.assertIn(f"cmake -S . -B {BUILD}/vitals-browser", output)
        self.assertIn("-DVITALS_DEBUG=0", output)
        self.assertIn("--target vitals.suprx-self", output)

    def test_root_options_reach_the_providers(self):
        # The root Makefile runs the component's inside the Docker image, with the option on its command line
        output = dry_run(ROOT, "vitals-browser", "DEBUG=2", "NATIVE=0")
        self.assertIn("docker run", output)
        self.assertIn("make -C vitals-browser DEBUG=2", output)

    def test_edition_reaches_the_crypto_builds(self):
        # LITE by default, FULL when asked, through the root Makefile too; anything else stops make
        self.assertIn("-DVITALS_EDITION=LITE", dry_run(ROOT / "vitals-ssl"))
        self.assertIn("-DVITALS_EDITION=FULL", dry_run(ROOT / "vitals-ssl", "EDITION=FULL"))
        self.assertIn("EDITION=FULL", dry_run(ROOT, "vitals-ssl", "EDITION=FULL", "NATIVE=0"))
        with self.assertRaises(subprocess.CalledProcessError):
            dry_run(ROOT, "vitals-ssl", "EDITION=SMALL", "NATIVE=0")

    def test_root_options_reach_the_providers_natively(self):
        # With NATIVE=1 (the default when VITASDK names an SDK) it runs here, with the same options
        # A stand-in SDK: the Makefile only checks its compiler is there
        with tempfile.TemporaryDirectory() as sdk:
            (Path(sdk) / "bin").mkdir()
            (Path(sdk) / "bin" / "arm-vita-eabi-gcc").touch()
            output = dry_run(ROOT, "vitals-browser", "DEBUG=2", "NATIVE=1", f"VITASDK={sdk}")
        self.assertNotIn("docker run", output)
        self.assertIn("sh -c 'make -C vitals-browser DEBUG=2", output)

    def test_each_debug_level_builds_apart(self):
        # The app carries every level, so they must not overwrite each other
        for level, folder in (("0", "vitals-browser "), ("1", "vitals-browser-debug1 "), ("2", "vitals-browser-debug2 ")):
            output = dry_run(ROOT / "vitals-browser", f"DEBUG={level}")
            self.assertIn(f"-B {BUILD}/{folder}", output)
            self.assertIn(f"-DVITALS_DEBUG={level}", output)

    def test_the_app_builds_every_debug_level(self):
        output = dry_run(ROOT / "vitals-app", "modules")
        for level in ("0", "1", "2"):
            self.assertIn(f"-C ../vitals-browser DEBUG={level}", output)
            self.assertIn(f"-C ../vitals-boot DEBUG={level}", output)


if __name__ == "__main__":
    unittest.main()
