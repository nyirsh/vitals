#!/usr/bin/env python3
"""Checks that vitals' libssl and libhttp take less memory than Sony's, for one console:

    shared/tools/memory_check.py psv|ps3|psp [--modules PATH]

Run it from anywhere, after that console's build: it measures the modules the app carries (PATH, or
where the build leaves them), as module_memory.py does. The default builds (libssl's Lite crypto with
the classic key exchange, and libhttp, both without debug output) must each take less than Sony's
module, or it exits with 1. Every other build is reported next to them, but can't fail the check: they
are choices in the app's Options. A build that is missing or can't be read does fail it.

The CI runs it for each console (.gitlab-ci.yml's memory stage), and releases nothing unless all pass."""

import argparse
import os
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from module_memory import module_memory  # noqa: E402

CRYPTOS = ("", "-pq", "-full", "-full-pq")
LEVELS = (0, 1, 2)


class Console:
    """name; modules, where its build leaves the modules (a folder, or the app's zip); build_name, a
    build's file there from (module, crypto, level); page, the bytes memory is given in; sony, how
    much Sony's modules take, measured the same way from a console's own"""

    def __init__(self, name, modules, build_name, page, sony):
        self.name, self.modules, self.build_name, self.page, self.sony = name, modules, build_name, page, sony


def flat(extension):
    return lambda module, crypto, level: f"{module}{crypto}{f'-debug{level}' if level else ''}{extension}"


# Sony's modules aren't in the repository, only their sizes. The apps' Options show the same ones
# (vitals_install_sony_module_memory; shared/tests/test_memory_check.py checks they agree)
CONSOLES = {
    # Firmware 3.65's vs0:sys/external
    "psv": Console("PS Vita", "psv/build/vitals-app/vitals-app.vpk",
                   lambda module, crypto, level: f"{f'debug/{level}/' if level else ''}{module}{crypto}.suprx",
                   1, {"libssl": 427820, "libhttp": 120656}),
    # Firmware 4.92 and 4.93's /dev_flash/sys/external. The PS3 gives a module 64 KB pages, which Sony's
    # segments fill to the byte: vitals' are counted in whole pages too, unlike in the Options
    "ps3": Console("PS3", "ps3/build/vitals-app/pkg_files/USRDIR", flat(".sprx"),
                   0x10000, {"libssl": 524288, "libhttp": 327680}),
    # Firmware 6.61's flash0:/kd, decrypted
    "psp": Console("PSP", "psp/build/vitals/install", flat(".prx"),
                   1, {"libssl": 203676, "libhttp": 116540}),
}


def builds(module):
    """Each build of module, the default first: (its description, crypto, level)"""
    for crypto in CRYPTOS if module == "libssl" else ("",):
        for level in LEVELS:
            words = []
            if module == "libssl":
                words.append("Full" if "full" in crypto else "Lite")
                if crypto.endswith("-pq"):
                    words.append("post-quantum")
            if level:
                words.append(f"debug {level}")
            yield ", ".join(words) or "release", crypto, level


def reader(path):
    """A function giving a build's first bytes (its headers are there) by its name in path"""
    if os.path.isdir(path):
        def read(name):
            with open(os.path.join(path, name), "rb") as file:
                return file.read(1 << 16)
        return read
    archive = zipfile.ZipFile(path)

    def read_zipped(name):
        with archive.open(name) as file:
            return file.read(1 << 16)
    return read_zipped


def check(console, path):
    """The report's lines, and what fails"""
    read = reader(path)
    lines, failures = [f"{console.name}: memory taken once loaded, in bytes"], []
    if console.page > 1:
        lines[0] += f" (whole {console.page // 1024} KB pages)"
    for module, sony in console.sony.items():
        lines += ["", f"{module:<36}{'memory':>9}{'against Sony':>22}", f"  {'Sony':<34}{sony:>9}"]
        for description, crypto, level in builds(module):
            default = not crypto and not level
            name = console.build_name(module, crypto, level)
            label = f"  {description}{' (default)' if default else ''}"
            try:
                memory = module_memory(read(name), console.page)
            except (OSError, KeyError, ValueError) as error:
                reason = "missing" if isinstance(error, (FileNotFoundError, KeyError)) else str(error)
                lines.append(f"{label:<36}{'-':>9}  {name}: {reason}")
                failures.append(f"{module}: {name}: {reason}")
                continue
            line = f"{label:<36}{memory:>9}{memory - sony:>+12}{(memory - sony) * 100 / sony:>+9.1f}%"
            if default:
                passed = memory < sony
                line += "  PASS" if passed else "  FAIL"
                if not passed:
                    over = f"{memory - sony} bytes more than" if memory > sony else "the same as"
                    failures.append(f"{module}: the default build takes {memory} bytes, {over} Sony's")
            lines.append(line)
    return lines, failures


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("console", choices=sorted(CONSOLES))
    parser.add_argument("--modules", metavar="PATH", help="the modules' folder, or the app's zip")
    arguments = parser.parse_args(argv)
    console = CONSOLES[arguments.console]
    path = arguments.modules or os.path.join(ROOT, console.modules)
    try:
        lines, failures = check(console, path)
    except (OSError, zipfile.BadZipFile) as error:
        print(f"{path}: can't be read, build {arguments.console} first ({error})")
        return 1
    print("\n".join(lines) + "\n")
    for failure in failures:
        print(f"FAIL {failure}")
    if not failures:
        print("PASS: the default libssl and libhttp each take less memory than Sony's")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
