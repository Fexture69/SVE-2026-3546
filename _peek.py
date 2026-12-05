import struct
d = open('lk_stock.bin', 'rb').read()
def u32(o): return struct.unpack_from('<I', d, o)[0]
def adrp(insn, pc):
    if insn & 0x9F000000 != 0x90000000: return None
    v = ((insn >> 29) & 3) | (((insn >> 5) & 0x7FFFF) << 2)
    if v & (1 << 20): v -= 1 << 21
    return (pc & ~0xFFF) + (v << 12)
def add_imm(insn):
    if insn & 0xFF000000 != 0x91000000: return None
    return ((insn >> 10) & 0xFFF) << (12 if insn & 0x400000 else 0), (insn >> 5) & 31, insn & 31
def find_xref(off):
    refs = []
    for o in range(0, len(d)-8, 4):
        p = adrp(u32(o), o)
        if p is None: continue
        a = add_imm(u32(o+4))
        if a is None: continue
        val, dst, src = a
        if src == (u32(o) & 31) and p + val == off:
            refs.append(o)
    return refs
for off in (0x178d53, 0x1588b6, 0x15c730, 0x171def, 0x151fd9, 0x16b0b3, 0x186556):
    print(hex(off), 'xrefs', [hex(x) for x in find_xref(off)])
