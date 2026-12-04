#!/usr/bin/env python3
"""Import stub archives with only the functions a module calls (cmake/vitals.cmake's
vitals_trimmed_stubs runs it before the module's link). PS3DK's stub archives are one object each
with every function of their library, 52 bytes of code and its tables apiece, which --gc-sections
can't take apart: libssl and libhttp carried all of liblv2, libnet and libfs, and libhttp all of
libssl's 114 functions, though they call a fraction of them.

Each STUB is built as PS3DK builds its own (nidgen archive, then for libnet its symbol renames,
scripts/build-libnet-archive.sh), from the same YAML with only the functions some input refers
to: so the stubs that stay are the same as PS3DK's. What the inputs call is followed through the
LIBRARIES the link adds after them (libc, liblv2's wrappers and the like, as the linker would take their
members): the boot plugin calls no stub itself, only liblv2's sysThreadCreate, which calls one. A
function missing from a trimmed archive that isn't empty fails the link, as PS3DK's whole archive
then defines its functions a second time, rather than going missing quietly.

    trim_stubs.py --toolchain-bin DIR --nidgen PATH --out-dir DIR [--abi ilp32]
                  --stub ARCHIVE=YAML[=RENAMES] ... --inputs OBJECT_OR_ARCHIVE ...
                  [--libraries ARCHIVE ...] [--imports-of PRX ...]

--imports-of keeps too what those modules import from the same libraries, uncalled: the in-place
boot plugin hands its own imports' descriptors to vitals' libssl and libhttp (vitals-xmb/src/
xmb_in_place.c), whose imports the system's loader doesn't see.

ARCHIVE is the YAML's archive_name (the output is lib<ARCHIVE>_stub.a); RENAMES is objcopy's
--redefine-syms file, whose old names count as references too."""

import argparse
import os
import subprocess
import sys


def undefined_symbols(nm, inputs):
    """Every symbol the inputs refer to without defining it (an archive's members' too)"""
    symbols = set()
    result = subprocess.run([nm, "-u", *inputs], check=True, capture_output=True, text=True)
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "U":
            symbols.add(parts[1])
    return symbols


def archive_members(nm, archive):
    """Each member of an archive: what it defines and what it refers to without defining it"""
    members = {}
    result = subprocess.run([nm, "-A", archive], check=True, capture_output=True, text=True)
    for line in result.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        # "archive:member:address T symbol", or "archive:member: U symbol" for an undefined one
        member = parts[0][:-1] if parts[0].endswith(":") else parts[0].rsplit(":", 1)[0]
        defined, undefined = members.setdefault(member, (set(), set()))
        kind, symbol = parts[-2], parts[-1]
        if kind == "U":
            undefined.add(symbol)
        elif kind not in ("w", "v"):
            defined.add(symbol)
    return members


def defined_symbols(nm, inputs):
    """Every symbol the inputs define"""
    result = subprocess.run([nm, "--defined-only", *inputs], check=True, capture_output=True, text=True)
    return {line.split()[-1] for line in result.stdout.splitlines() if len(line.split()) == 3}


def follow_libraries(nm, symbols, defined, libraries):
    """The symbols, with what the libraries' members that define them refer to in turn, as the
    linker takes those members (the first library to define one, in the order given), until nothing
    new is needed"""
    members = [member for library in libraries for member in archive_members(nm, library).items()]
    taken, pending = set(), set(symbols) - defined
    while pending:
        symbol = pending.pop()
        for name, (member_defines, member_needs) in members:
            if name not in taken and symbol in member_defines:
                taken.add(name)
                defined |= member_defines
                new = member_needs - defined - symbols
                symbols |= member_needs
                pending |= new
                break
        pending -= defined
    return symbols


def split_yaml(path):
    """The YAML's header (through "exports:") and its entries, each its lines as they are, with
    its name: a line-wise read, as PS3DK's lists are flat and nidgen reads them back"""
    with open(path) as file:
        lines = file.read().splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.rstrip() == "exports:") + 1
    except StopIteration:
        sys.exit(f"{path}: no exports:")
    header, entries, current = lines[:start], [], None
    for line in lines[start:]:
        stripped = line.lstrip()
        if stripped.startswith("- name:"):
            current = [stripped.split(":", 1)[1].strip().strip("'\""), [line]]
            entries.append(current)
        elif current is not None:
            current[1].append(line)
        elif stripped and not stripped.startswith("#"):
            sys.exit(f"{path}: unexpected line before the first entry: {line}")
    return header, entries


def library_name(header):
    """The YAML's library (the import's name, as a PRX lists it)"""
    for line in header:
        if line.startswith("library:"):
            return line.split(":", 1)[1].strip().strip("'\"")
    return None


def entry_nid(lines):
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("nid:"):
            return int(stripped.split(":", 1)[1].strip().strip("'\""), 16)
    return None


def prx_imports(paths):
    """{(library, NID)} the modules import"""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from prx import Prx
    wanted = set()
    for path in paths:
        for library, entries in Prx(path).imports():
            wanted |= {(library, nid) for nid, _stub in entries}
    return wanted


def renames(path):
    """objcopy --redefine-syms' pairs: old name, new name"""
    pairs = {}
    if path:
        with open(path) as file:
            for line in file:
                parts = line.split()
                if len(parts) == 2:
                    pairs[parts[0]] = parts[1]
    return pairs


def aliases(lines):
    """The other names an entry's function goes by (its "aliases:" list), each defined by its stub too:
    liblv2's sys_ppu_thread_create is also sysThreadCreateEx"""
    names, listing = [], False
    for line in lines[1:]:
        stripped = line.strip()
        if stripped == "aliases:":
            listing = True
        elif listing and stripped.startswith("- "):
            names.append(stripped[2:].strip().strip("'\""))
        elif listing:
            listing = False
    return names


def referenced(entry, symbols, renamed):
    """Whether a function is called or taken, by its name or an alias: its descriptor (name), its code
    (.name, __name), its stub's tables (name_stub), or the name its descriptor is renamed to"""
    names = set()
    for name in [entry[0], *aliases(entry[1])]:
        names |= {name, "." + name, "__" + name, name + "_stub"}
        if name in renamed:
            names.add(renamed[name])
    return not names.isdisjoint(symbols)


def tool(directory, name):
    path = os.path.join(directory, "powerpc64-ps3-elf-" + name)
    if not os.path.exists(path):
        sys.exit(f"{path}: not found")
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--toolchain-bin", required=True)
    parser.add_argument("--nidgen", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--abi", default="ilp32")
    parser.add_argument("--stub", action="append", required=True)
    parser.add_argument("--inputs", nargs="+", required=True)
    parser.add_argument("--libraries", nargs="*", default=[])
    parser.add_argument("--imports-of", nargs="*", default=[])
    arguments = parser.parse_args()

    nm, objcopy, ar = (tool(arguments.toolchain_bin, name) for name in ("nm", "objcopy", "ar"))
    symbols = undefined_symbols(nm, arguments.inputs)
    if arguments.libraries:
        symbols = follow_libraries(nm, symbols, defined_symbols(nm, arguments.inputs), arguments.libraries)
    wanted = prx_imports(arguments.imports_of)
    os.makedirs(arguments.out_dir, exist_ok=True)
    for spec in arguments.stub:
        parts = spec.split("=")
        if len(parts) not in (2, 3):
            sys.exit(f"--stub {spec}: ARCHIVE=YAML[=RENAMES]")
        archive_name, yaml = parts[0], parts[1]
        renamed = renames(parts[2] if len(parts) == 3 else None)
        header, entries = split_yaml(yaml)
        library = library_name(header)
        kept = [entry for entry in entries
                if referenced(entry, symbols, renamed) or (library, entry_nid(entry[1])) in wanted]
        work = os.path.join(arguments.out_dir, archive_name)
        os.makedirs(work, exist_ok=True)
        archive = os.path.join(arguments.out_dir, f"lib{archive_name}_stub.a")
        if os.path.exists(archive):
            os.remove(archive)
        if not kept:
            # Nothing called: an empty archive, so the link line stays the same
            subprocess.run([ar, "rc", archive], check=True)
            print(f"trim_stubs: {archive_name}: none of {len(entries)} called")
            continue
        trimmed = os.path.join(work, f"{archive_name}.yaml")
        with open(trimmed, "w") as file:
            file.write("\n".join(header + [line for entry in kept for line in entry[1]]) + "\n")
        subprocess.run([arguments.nidgen, "archive", "--input", trimmed, "--toolchain-bin",
                        arguments.toolchain_bin, "--out-dir", work, "--abi", arguments.abi],
                       check=True, stdout=subprocess.DEVNULL)
        built = [name for name in os.listdir(work) if name.endswith("_stub.a")]
        if len(built) != 1:
            sys.exit(f"{work}: expected one stub archive from nidgen, found {built}")
        built = os.path.join(work, built[0])
        if renamed:
            subprocess.run([objcopy, f"--redefine-syms={parts[2]}", built, archive], check=True)
        else:
            os.replace(built, archive)
        print(f"trim_stubs: {archive_name}: {len(kept)} of {len(entries)} functions")


if __name__ == "__main__":
    main()
