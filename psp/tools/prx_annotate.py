"""Marks a module's disassembly with what its tables say: each import stub's library and name, and
each export's name, at its address and at every call to it. Names come from NIDs: a PSP NID is the
first 4 bytes of the SHA-1 of the name, so a list of candidate names (one a line) names whatever
it contains.
Usage: prx_annotate.py module.dis tables.txt names.txt   (tables.txt from prx_tables.py; the
disassembly from psp-objdump -D -b binary -m mips:allegrex -EL of the first segment)
Writes module.ann"""
import re, sys, hashlib
dis, libfile, namefile = sys.argv[1], sys.argv[2], sys.argv[3]
mod = dis[:-4] if dis.endswith('.dis') else dis
names = {}
for l in open(namefile):
    n = l.split()[-1] if l.split() else ''
    if n: names.setdefault('0x%08X' % int.from_bytes(hashlib.sha1(n.encode()).digest()[:4], 'little'), n)
lab = {}
for l in open(libfile):
    p = l.split()
    if p[0] == 'IMPORT':
        lib, stubs, nids = p[1], int(p[4], 16), p[5:]
        for k, nid in enumerate(nids):
            lab[stubs + 8*k] = '%s:%s' % (lib, names.get(nid, nid))
    elif p[0] == 'EXPORT':
        for e in p[6:]:
            nid, a = e.split('@')
            lab[int(a, 16)] = 'EXPORT ' + names.get(nid, nid)
out = []
for l in open(mod + '.dis'):
    m = re.match(r'\s*([0-9a-f]+):', l)
    if m:
        a = int(m.group(1), 16)
        if a in lab: out.append('\n<%s>:\n' % lab[a])
        j = re.search(r'\b(jal|j)\s+0x([0-9a-f]+)', l)
        if j and int(j.group(2), 16) in lab:
            l = l.rstrip() + '    ; ' + lab[int(j.group(2), 16)] + '\n'
    out.append(l)
open(mod + '.ann', 'w').writelines(out)
