"""A PSP PRX's imports and exports, read through its module info, so Sony's decrypted modules
(which have no section headers) work too. Usage: prx_tables.py module.prx
Prints MODULE name attr version, then IMPORT library version attr stubs nid..., then
EXPORT library version attr functions variables nid@address..."""
import struct, sys
data = open(sys.argv[1], 'rb').read()
phoff, = struct.unpack_from('<I', data, 0x1c)
phentsize, phnum = struct.unpack_from('<HH', data, 0x2a)
segs = [struct.unpack_from('<IIIIIIII', data, phoff + i * phentsize) for i in range(phnum)]
def off(vaddr):
    for t, o, va, pa, fsz, msz, fl, al in segs:
        if t == 1 and va <= vaddr < va + fsz: return o + vaddr - va
    raise ValueError(hex(vaddr))
def cstr(v): o = off(v); return data[o:data.index(b'\0', o)].decode()
mi = segs[0][3] & 0x7fffffff  # a PRX's first p_paddr: the module info's file offset
attr, ver = struct.unpack_from('<HH', data, mi)
name = data[mi+4:mi+32].split(b'\0')[0].decode()
gp, ent_top, ent_end, stub_top, stub_end = struct.unpack_from('<IIIII', data, mi + 32)
print('MODULE', name, hex(attr), hex(ver))
p = stub_top
while p < stub_end:
    o = off(p)
    nm, v, a, esz, nvar, nfun, nids, stubs = struct.unpack_from('<IHHBBHII', data, o)
    print('IMPORT', cstr(nm), hex(v), hex(a), hex(stubs), ' '.join('0x%08X' % struct.unpack_from('<I', data, off(nids) + 4*k)[0] for k in range(nfun)))
    p += esz * 4
p = ent_top
while p < ent_end:
    o = off(p)
    nm, v, a, esz, nvar, nfun, ent = struct.unpack_from('<IHHBBHI', data, o)
    n = nfun + nvar
    nids = [struct.unpack_from('<I', data, off(ent) + 4*k)[0] for k in range(n)]
    addrs = [struct.unpack_from('<I', data, off(ent) + 4*(n + k))[0] for k in range(n)]
    print('EXPORT', cstr(nm) if nm else 'syslib', hex(v), hex(a), nfun, nvar, ' '.join('0x%08X@%X' % x for x in zip(nids, addrs)))
    p += esz * 4
