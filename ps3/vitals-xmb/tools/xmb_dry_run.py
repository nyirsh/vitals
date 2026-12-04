#!/usr/bin/env python3
"""What the in-place dry run (make plugin XMB=dry) should have logged, made on the Mac from
the same image: the code it would write over the XMB's SSL-C and libhttp, and its data at the
address the console gave it (before its imports, which are the console's own), each as FNV-1a.

    vitals-xmb/tools/xmb_dry_run.py --image build/xmb_image-debug1.bin --log fetched/vitals.log
    vitals-xmb/tools/xmb_dry_run.py --image build/xmb_image-debug1.bin --data-address 0x30120000
    vitals-xmb/tools/xmb_dry_run.py --scan fetched/vitals.log

With --log, the console's lines are read from the log and compared (exit 1 on a difference); the
XMB's binary search, which the loader copies into the code from the console's XMB, comes from the
same dump of 4.93's vsh.elf vsh_ssl.py reads"""
import argparse
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HEADER = os.path.join(HERE, "..", "src", "xmb_493.h")
sys.path.insert(0, HERE)
import vsh_ssl  # noqa: E402
import xmb_image  # noqa: E402

LOGGED = {
    "data_address": re.compile(r"xmb: in place: vitals' data at ([0-9A-Fa-f]{8})"),
    "data_fnv1a": re.compile(r"xmb: in place: data checksum \(before imports\) ([0-9A-Fa-f]{8})"),
    "code_fnv1a": re.compile(r"xmb: in place: code checksum ([0-9A-Fa-f]{8})"),
}


SCAN = re.compile(r"xmb: scan: ([eh])((?: [0-9A-F]{8}=[0-9A-F]{8})+)")
SCAN_PLUGIN = re.compile(r"xmb: scan: this plugin at ([0-9A-F]{8}) \(code ([0-9A-F]{8})\), its data at ([0-9A-F]{8})")
SCAN_DONE = re.compile(r"xmb: scan: done.*")
# Around this plugin's own code and data: its tables of the XMB's addresses, not the XMB's pointers
PLUGIN_REACH = 0x20000


def scanned(path):
    """The last pointer scan in a log: ({address: word} of vsh.elf's data, of the rest, the plugin's
    addresses, the closing line)"""
    elf, rest, plugin, done = {}, {}, [], None
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            match = SCAN_PLUGIN.search(line)
            if match:
                elf, rest, done = {}, {}, None
                plugin = [int(group, 16) for group in match.groups()]
                continue
            match = SCAN_DONE.search(line)
            if match:
                done = match.group(0)
                continue
            match = SCAN.search(line)
            if match:
                for pair in match.group(2).split():
                    address, word = (int(part, 16) for part in pair.split("="))
                    (elf if match.group(1) == "e" else rest)[address] = word
    return elf, rest, plugin, done


def file_word(vsh, address):
    """vsh.elf's word at address, 0 in its bss"""
    for offset, vaddr, size in vsh.segments:
        if vaddr <= address < vaddr + size:
            return int.from_bytes(vsh.data[offset + address - vaddr:offset + address - vaddr + 4], "big")
    return 0


def report_scan(path, vsh):
    """What the scan found that vsh.elf doesn't have: the XMB's pointers into the block made at run time"""
    defines, _exports = xmb_image.read_header(HEADER)
    low, high = defines["XMB_BLOCK_START"], defines["XMB_BLOCK_END"]
    elf, rest, plugin, done = scanned(path)
    if done is None:
        raise SystemExit(f"{path}: no complete pointer scan in it")
    print(done)

    def what(word):
        if low <= word < high:
            return f"code {word:#x}"
        return f"descriptor {word:#x} of {file_word(vsh, word):#x}"

    changed = {a: w for a, w in elf.items() if file_word(vsh, a) != w}
    print(f"vsh.elf's data: {len(elf)} hits, {len(changed)} not as vsh.elf has them")
    for address, word in sorted(changed.items()):
        print(f"  {address:#010x} = {word:#010x} ({what(word)}; vsh.elf has {file_word(vsh, address):#x})")
    mine = [a for a in rest if any(abs(a - p) < PLUGIN_REACH for p in plugin)]
    others = {a: w for a, w in rest.items() if a not in mine}
    print(f"elsewhere: {len(rest)} hits, {len(mine)} near this plugin, {len(others)} others")
    for address, word in sorted(others.items()):
        print(f"  {address:#010x} = {word:#010x} ({what(word)})")


PIECE = re.compile(r"xmb: in place: piece ([0-9A-Fa-f]{8}) ([0-9A-Fa-f]{8})")
PIECE_SIZE = 16 * 1024


def pieces(code):
    """{offset: FNV-1a} of each piece the loader streams"""
    return {at: xmb_image.fnv1a(bytes(code[at:at + PIECE_SIZE])) for at in range(0, len(code), PIECE_SIZE)}


def loaded_code(image, data_address, vsh):
    """The code as the loader makes it with its data at data_address"""
    parts = xmb_image.parse(image)
    code, data = xmb_image.load(image, data_address)
    # The XMB's own binary search, from where the XMB has it (xmb_493.h's XMB_KEEP), to where the image
    # puts it (the header's keep)
    keep = parts["keep"] - parts["block_start"]
    defines, _exports = xmb_image.read_header(HEADER)
    base = vsh.offset(defines["XMB_KEEP"])
    code[keep:keep + parts["keep_size"]] = vsh.data[base:base + parts["keep_size"]]
    start = vsh.offset(parts["block_start"])
    if xmb_image.fnv1a(vsh.data[start:start + parts["block_size"]]) != parts["block_fnv1a"]:
        raise SystemExit("the vsh.elf given isn't the XMB the image was made for")
    return code, data


def expected(image, data_address, vsh):
    """(code FNV-1a, data FNV-1a) as the loader makes them with its data at data_address"""
    code, data = loaded_code(image, data_address, vsh)
    return xmb_image.fnv1a(bytes(code)), xmb_image.fnv1a(bytes(data))


def logged_pieces(path):
    """The last dry run's pieces in a log: {offset: FNV-1a}"""
    found = {}
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            if LOGGED["data_address"].search(line):
                found = {}
            match = PIECE.search(line)
            if match:
                found[int(match.group(1), 16)] = int(match.group(2), 16)
    return found


def logged(path):
    """The last dry run's values in a log: {name: int}"""
    found = {}
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            for name, pattern in LOGGED.items():
                match = pattern.search(line)
                if match:
                    if name == "data_address":
                        found = {}
                    found[name] = int(match.group(1), 16)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    dumps = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(HERE))), "dumps", "ps3", "4.93-cex")
    parser.add_argument("--image")
    parser.add_argument("--vsh", default=os.path.join(dumps, "vsh", "evilnat-cobra-8.5", "vsh.elf"))
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--log", help="the console's vitals.log, compared")
    source.add_argument("--scan", help="the console's vitals.log: its pointer scan, against vsh.elf")
    source.add_argument("--data-address", type=lambda text: int(text, 0), help="print what it would log there")
    arguments = parser.parse_args()
    if arguments.scan:
        report_scan(arguments.scan, vsh_ssl.Vsh(arguments.vsh))
        return
    if not arguments.image:
        parser.error("--image is needed with --log and --data-address")
    with open(arguments.image, "rb") as file:
        image = file.read()
    vsh = vsh_ssl.Vsh(arguments.vsh)
    if arguments.data_address is not None:
        code, data = expected(image, arguments.data_address, vsh)
        print(f"data at {arguments.data_address:08X}: data checksum {data:08X}, code checksum {code:08X}")
        return
    found = logged(arguments.log)
    if set(found) != set(LOGGED):
        raise SystemExit(f"{arguments.log}: no complete in-place dry run in it (found {sorted(found)})")
    code, data = expected(image, found["data_address"], vsh)
    print(f"data at {found['data_address']:08X}")
    differ = False
    for name, mine in (("data", data), ("code", code)):
        theirs = found[f"{name}_fnv1a"]
        same = theirs == mine
        differ |= not same
        print(f"  {name} checksum: console {theirs:08X}, Mac {mine:08X}{'' if same else '  DIFFERENT'}")
    theirs = logged_pieces(arguments.log)
    if theirs and code != found["code_fnv1a"]:
        mine = pieces(loaded_code(image, found["data_address"], vsh)[0])
        wrong = [at for at in sorted(mine) if theirs.get(at) != mine[at]]
        print(f"  pieces that differ ({len(wrong)} of {len(mine)}): " + ", ".join(f"{at:#x}" for at in wrong))
    sys.exit(1 if differ else 0)


if __name__ == "__main__":
    main()
