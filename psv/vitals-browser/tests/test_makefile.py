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

    def test_crypto_settings_reach_the_crypto_builds(self):
        # CRYPTO sets CIPHERS and OPTIMIZE (LITE: LITE and SIZE, the default; FULL: FULL and SPEED),
        # each of which can be given on its own, through the root Makefile too; anything else stops make
        ssl = ROOT / "vitals-ssl"
        self.assertIn("-DVITALS_CIPHERS=LITE -DVITALS_OPTIMIZE=SIZE", dry_run(ssl))
        self.assertIn("-DVITALS_CIPHERS=FULL -DVITALS_OPTIMIZE=SPEED", dry_run(ssl, "CRYPTO=FULL"))
        self.assertIn("-DVITALS_CIPHERS=FULL -DVITALS_OPTIMIZE=SIZE", dry_run(ssl, "CRYPTO=FULL", "OPTIMIZE=SIZE"))
        self.assertIn("-DVITALS_CIPHERS=FULL -DVITALS_OPTIMIZE=SIZE", dry_run(ssl, "CIPHERS=FULL"))
        self.assertIn("CIPHERS=FULL OPTIMIZE=SPEED", dry_run(ROOT, "vitals-ssl", "CRYPTO=FULL", "NATIVE=0"))
        for bad in ("CRYPTO=SMALL", "CIPHERS=SOME", "OPTIMIZE=O3"):
            with self.assertRaises(subprocess.CalledProcessError):
                dry_run(ROOT, "vitals-ssl", bad, "NATIVE=0")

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

    def test_each_libssl_crypto_builds_apart(self):
        # The app carries libssl in every crypto, each in its own folder; the default keeps build/vitals-ssl,
        # whose stubs the other modules link
        ssl = ROOT / "vitals-ssl"
        for arguments, folder in (((), "vitals-ssl"), (("PQ=ON",), "vitals-ssl-pq"),
                                  (("CRYPTO=FULL",), "vitals-ssl-full"),
                                  (("CRYPTO=FULL", "PQ=ON"), "vitals-ssl-full-pq")):
            self.assertIn(f"-B {BUILD}/{folder} ", dry_run(ssl, *arguments))
            self.assertIn(f"-B {BUILD}/{folder}-debug2 ", dry_run(ssl, *arguments, "DEBUG=2"))
        self.assertIn(f"-B {BUILD}/vitals-ssl-full-size ", dry_run(ssl, "CIPHERS=FULL"))
        self.assertIn(f"-B {BUILD}/vitals-ssl-speed ", dry_run(ssl, "OPTIMIZE=SPEED"))

    def test_the_app_builds_every_libssl_crypto(self):
        # Each at every level, with its crypto set whatever the app's make was given
        output = dry_run(ROOT / "vitals-app", "modules", "CRYPTO=FULL", "PQ=ON")
        for crypto, optimize in (("LITE", "SIZE"), ("FULL", "SPEED")):
            for pq in ("OFF", "ON"):
                for level in ("0", "1", "2"):
                    self.assertIn(f"-C ../vitals-ssl DEBUG={level} CRYPTO={crypto} CIPHERS={crypto} "
                                  f"OPTIMIZE={optimize} PQ={pq}", output)
        for folder in ("vitals-ssl", "vitals-ssl-debug1", "vitals-ssl-pq-debug2", "vitals-ssl-full-pq"):
            self.assertIn(f"-B {BUILD}/{folder} ", output)

    def test_the_stubs_are_the_default_cryptos(self):
        output = dry_run(ROOT, "stubs-ssl", "CRYPTO=FULL", "PQ=ON", "NATIVE=0")
        self.assertIn("make -C vitals-ssl", output)
        self.assertIn("DEBUG=0 CRYPTO=LITE CIPHERS=LITE OPTIMIZE=SIZE PQ=OFF", output)


if __name__ == "__main__":
    unittest.main()
