#!/usr/bin/env python3
"""The Vita3K installers, each one file with vitals inside it, for the release (make in vita3k/,
which builds the modules first):

    build/vita3k-linux-install.sh     install.sh, run with bash
    build/vita3k-macos-install.sh     the same script, under its macOS name
    build/vita3k-windows-install.bat  install.ps1, a .bat that runs its PowerShell

What they carry: the three debug levels' libhttp and libssl built for Vita3K (build/, make modules),
libssl's in each of its four crypto builds (Lite or Full, classic or post-quantum key exchange:
libssl-full-pq-debug1.suprx and the like, as the Options pick), fake-signed as Vita3K and a hacked Vita load them, both apps' Mozilla bundle, the Vita app's Sony
certificates (which Mozilla's leave out) and example redirects.txt, the changelog, the credits and
the third-party notices with their licenses. The payload follows a line __VITALS_PAYLOAD__ as base64:
a .tar.gz for the shell script, a .zip for Windows', both the same byte for byte at every build of
the same files"""
import argparse
import base64
import gzip
import io
import os
from pathlib import Path
import re
import sys
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent
MARKER = "__VITALS_PAYLOAD__"
LEVELS = ("", "-debug1", "-debug2")
# libssl's crypto suffixes, before the debug level's (shared/app/installed.h's vitals_crypto_suffix)
CRYPTO = ("", "-pq", "-full", "-full-pq")
# A zip's earliest date, for builds that don't depend on when they ran
ZIP_DATE = (1980, 1, 1, 0, 0, 0)


def collect(build):
    """(name in the payload, bytes) for everything the installers carry"""
    sources = []
    for crypto in CRYPTO:
        for level in LEVELS:
            sources.append((f"libssl{crypto}{level}.suprx", build / f"vitals-ssl{crypto}{level}" / "libssl.suprx"))
    for level in LEVELS:
        sources.append((f"libhttp{level}.suprx", build / f"vitals-http{level}" / "libhttp.suprx"))
    sources += [
        ("cacert.pem", REPOSITORY / "shared/assets/mozilla-certs.pem"),
        ("sony-certs.pem", REPOSITORY / "psv/vitals-app/assets/sony-certs.pem"),
        ("redirects.txt", REPOSITORY / "psv/vitals-app/assets/redirects.txt"),
        ("CHANGELOG.md", REPOSITORY / "CHANGELOG.md"),
        ("CREDITS.md", REPOSITORY / "CREDITS.md"),
        ("THIRD_PARTY_NOTICES.md", REPOSITORY / "THIRD_PARTY_NOTICES.md"),
    ]
    sources += [(f"licenses/{path.name}", path) for path in sorted((REPOSITORY / "licenses").glob("*.txt"))]
    missing = [str(path) for _name, path in sources if not path.is_file()]
    if missing:
        raise SystemExit(f"missing: {', '.join(missing)} (make modules first)")
    files = []
    for name, path in sources:
        data = path.read_bytes()
        # Fake-signed SELFs (0x00C0 at offset 8): the scripts tell vitals' modules from Sony's by it
        if name.endswith(".suprx") and (data[:4] != b"SCE\0" or data[8:10] != b"\xc0\x00"):
            raise SystemExit(f"{path} isn't a fake-signed module")
        files.append((name, data))
    return files


def tar_gz(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), compresslevel=9, mtime=0)


def zip_file(files):
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, data in files:
            info = zipfile.ZipInfo(name, ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, data)
    return raw.getvalue()


def lines(data):
    text = base64.b64encode(data).decode("ascii")
    return [text[i:i + 76] for i in range(0, len(text), 76)]


def fill(template, version, name):
    text = template.replace("@VERSION@", version).replace("@NAME@", name)
    left = re.findall(r"@[A-Z_]+@", text)
    if left:
        raise SystemExit(f"left unfilled: {', '.join(sorted(set(left)))}")
    if re.search(rf"^{MARKER}$", text, re.M):
        raise SystemExit(f"the template has a line {MARKER} of its own")
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build", type=Path, default=HERE / "build")
    parser.add_argument("--out", type=Path, default=HERE / "build")
    args = parser.parse_args()
    version = (REPOSITORY / "VERSION").read_text(encoding="utf-8").strip()
    files = collect(args.build)
    args.out.mkdir(parents=True, exist_ok=True)

    shell = (HERE / "install.sh").read_text(encoding="utf-8")
    payload = "\n".join([MARKER, *lines(tar_gz(files))]) + "\n"
    for name in ("vita3k-linux-install.sh", "vita3k-macos-install.sh"):
        path = args.out / name
        path.write_bytes((fill(shell, version, name) + payload).encode("utf-8"))
        os.chmod(path, 0o755)
        print(f"{path}: {path.stat().st_size} bytes")

    # cmd reads a .bat line by line and wants CRLF
    windows = fill((HERE / "install.ps1").read_text(encoding="utf-8"), version, "vita3k-windows-install.bat")
    text = windows.replace("\r\n", "\n") + "\n".join([MARKER, *lines(zip_file(files))]) + "\n"
    path = args.out / "vita3k-windows-install.bat"
    path.write_bytes(text.replace("\n", "\r\n").encode("utf-8"))
    print(f"{path}: {path.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
