#!/usr/bin/env python3
"""The RPCS3 installers in build/, for the release (make in rpcs3/, which builds the PS3 app first),
from emulator.sh and emulator.ps1 here and what every emulator's share (shared/installer).

What they carry is the PS3 app's own (its staged USRDIR, make app in ps3/): the three debug levels'
libhttp and libssl, libssl's in each of its four crypto builds (Lite or Full, classic or post-quantum
key exchange: libssl-full-pq-debug1.sprx and the like, as the Options pick), fake-signed as RPCS3 and a
console's custom firmware load them, Mozilla's bundle, the example redirects.txt, the changelog, the
credits and the third-party notices with their licenses. Sony's CAs, which Mozilla's certificates leave
out, are ps3/common/sony_cas.h's"""
import argparse
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
PS3 = REPOSITORY / "ps3"
sys.path.insert(0, str(REPOSITORY / "shared" / "installer"))
import installers  # noqa: E402

# Fake-signed SELFs' key revision, 0x8000
SIGNATURE = b"\x80"
FILES = [f"{module}{suffix}.sprx" for module, suffix in installers.BUILDS]
FILES += ["cacert.pem", "redirects.txt", "CHANGELOG.md", "CREDITS.md", "THIRD_PARTY_NOTICES.md"]


def sony_cas():
    """ps3/common/sony_cas.h's list as "file offset length" lines (length 0: the whole file)"""
    header = (PS3 / "common" / "sony_cas.h").read_text(encoding="utf-8")
    entries = re.findall(r"\{(\d+), \d+, (\d+), (\d+), 0x[0-9a-f]+u, \{", header)
    if not entries:
        raise SystemExit("ps3/common/sony_cas.h: no CAs found")
    return "\n".join(f"{f'CA{int(n):02d}.cer' if int(n) else 'CA_LIST.cer'} {int(offset)} {int(length)}"
                     for n, offset, length in entries)


def sources(usrdir):
    """(name in the payload, path) for everything the installers carry"""
    licenses = sorted((usrdir / "licenses").glob("*.txt"))
    return [(name, usrdir / name) for name in FILES] + [(f"licenses/{path.name}", path) for path in licenses]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--usrdir", type=Path, default=PS3 / "build/vitals-app/pkg_files/USRDIR")
    parser.add_argument("--out", type=Path, default=HERE / "build")
    args = parser.parse_args()
    files = installers.read(sources(args.usrdir), SIGNATURE, "make app in ps3/ first, without SIGNED=1")
    installers.write(HERE, "RPCS3", files, args.out, {"SONY_CAS": sony_cas()})
    return 0


if __name__ == "__main__":
    sys.exit(main())
