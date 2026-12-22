#!/usr/bin/env python3
"""The Vita3K installers in build/, for the release (make in vita3k/, which builds the modules first),
from emulator.sh and emulator.ps1 here and what every emulator's share (shared/installer).

What they carry: the three debug levels' libhttp and libssl built for Vita3K (build/, make modules),
libssl's in each of its four crypto builds (Lite or Full, classic or post-quantum key exchange:
libssl-full-pq-debug1.suprx and the like, as the Options pick), fake-signed as Vita3K and a hacked Vita
load them, both apps' Mozilla bundle, the Vita app's Sony certificates (which Mozilla's leave out) and
example redirects.txt, the changelog, the credits and the third-party notices with their licenses"""
import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
sys.path.insert(0, str(REPOSITORY / "shared" / "installer"))
import installers  # noqa: E402

# Fake-signed SELFs' 0x00C0
SIGNATURE = b"\xc0\x00"


def sources(build):
    """(name in the payload, path) for everything the installers carry"""
    return [
        *((f"{module}{suffix}.suprx", build / f"vitals-{module[3:]}{suffix}" / f"{module}.suprx")
          for module, suffix in installers.BUILDS),
        ("cacert.pem", REPOSITORY / "shared/assets/mozilla-certs.pem"),
        ("sony-certs.pem", REPOSITORY / "psv/vitals-app/assets/sony-certs.pem"),
        ("redirects.txt", REPOSITORY / "psv/vitals-app/assets/redirects.txt"),
        *((name, REPOSITORY / name) for name in ("CHANGELOG.md", "CREDITS.md", "THIRD_PARTY_NOTICES.md")),
        *((f"licenses/{path.name}", path) for path in sorted((REPOSITORY / "licenses").glob("*.txt"))),
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build", type=Path, default=HERE / "build")
    parser.add_argument("--out", type=Path, default=HERE / "build")
    args = parser.parse_args()
    files = installers.read(sources(args.build), SIGNATURE, "make modules first")
    installers.write(HERE, "Vita3K", files, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
