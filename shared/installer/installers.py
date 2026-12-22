"""Builds an emulator's installers (vita3k/make_installers.py, rpcs3/make_installers.py), each one file
with vitals inside it:

    <emulator>-linux-install.sh     the emulator's emulator.sh, then install.sh, run with bash
    <emulator>-macos-install.sh     the same script, under its macOS name
    <emulator>-windows-install.bat  start.bat, the emulator's emulator.ps1, then install.ps1: a .bat that
                                    runs its PowerShell

What they carry follows a line __VITALS_PAYLOAD__ as base64: a .tar.gz for the shell script, a .zip for
Windows', both the same byte for byte at every build of the same files"""
import base64
import gzip
import io
import os
from pathlib import Path
import re
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parent.parent
MARKER = "__VITALS_PAYLOAD__"
LEVELS = ("", "-debug1", "-debug2")
# libssl's crypto suffixes, before the debug level's (shared/app/installed.h's vitals_crypto_suffix)
CRYPTO = ("", "-pq", "-full", "-full-pq")
# Every build the installers' Options pick from, without its extension
BUILDS = ([("libssl", crypto + level) for crypto in CRYPTO for level in LEVELS] +
          [("libhttp", level) for level in LEVELS])
# A zip's earliest date, for builds that don't depend on when they ran
ZIP_DATE = (1980, 1, 1, 0, 0, 0)


def read(sources, signature, hint):
    """(name in the payload, bytes) for each (name, path) of sources. The modules have to be
    fake-signed, with signature at offset 8: the emulators load those, and the scripts tell vitals'
    from Sony's by it"""
    missing = [str(path) for _name, path in sources if not path.is_file()]
    if missing:
        raise SystemExit(f"missing: {', '.join(missing)} ({hint})")
    files = []
    for name, path in sources:
        data = path.read_bytes()
        if name.endswith("prx") and (data[:4] != b"SCE\0" or not data[8:].startswith(signature)):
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


def script(parts, payload, values):
    """The parts one after another with their @NAME@s filled in, then the payload"""
    text = "\n".join(part.read_text(encoding="utf-8").replace("\r\n", "\n") for part in parts)
    for name, value in values.items():
        text = text.replace(f"@{name}@", value)
    left = re.findall(r"@[A-Z_]+@", text)
    if left:
        raise SystemExit(f"left unfilled: {', '.join(sorted(set(left)))}")
    if re.search(rf"^{MARKER}$", text, re.M):
        raise SystemExit(f"the scripts have a line {MARKER} of their own")
    encoded = base64.b64encode(payload).decode("ascii")
    return "\n".join([text + MARKER, *(encoded[i:i + 76] for i in range(0, len(encoded), 76))]) + "\n"


def write(emulator, name, files, out, values=None):
    """The three installers in out, from the scripts in the folder emulator and the files read() gave.
    name is the emulator's as people know it, values what else its scripts have to fill in"""
    out.mkdir(parents=True, exist_ok=True)
    version = (REPOSITORY / "VERSION").read_text(encoding="utf-8").strip()
    values = {"VERSION": version, "EMULATOR": name, **(values or {})}
    shell = (emulator / "emulator.sh", HERE / "install.sh")
    windows = (HERE / "start.bat", emulator / "emulator.ps1", HERE / "install.ps1")
    for system, parts, pack in (("linux", shell, tar_gz), ("macos", shell, tar_gz), ("windows", windows, zip_file)):
        path = out / f"{emulator.name}-{system}-install.{'bat' if system == 'windows' else 'sh'}"
        text = script(parts, pack(files), {**values, "NAME": path.name})
        if system == "windows":
            # cmd reads a .bat line by line and wants CRLF
            text = text.replace("\n", "\r\n")
        path.write_bytes(text.encode("utf-8"))
        if system != "windows":
            os.chmod(path, 0o755)
        print(f"{path}: {path.stat().st_size} bytes")
