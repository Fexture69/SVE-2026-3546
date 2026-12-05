import struct
lk = open('lk_stock.bin','rb').read()
BASE = 0xf4800000
def u32(o): return struct.unpack_from('<I', lk, o)[0]
def signed(v,b):
    s=1<<(b-1); return (v^s)-s
def adrp_add(o):
    a=u32(o)
    if a&0x9F000000!=0x90000000: return None
    imm=((a>>29)&3)|(((a>>5)&0x7FFFF)<<2)
    page=(o&~0xFFF)+(signed(imm,21)<<12)
    for d in range(4,17,4):
        add=u32(o+d)
        if add&0xFF000000==0x91000000 and (add>>5)&31==a&31:
            return page+(((add>>10)&0xFFF)<<(12 if add&0x400000 else 0))
    return None
def cstr(p):
    if not (0<=p<len(lk)): return None
    e=lk.find(b'\0',p)
    s=lk[p:e]
    if s and all(32<=c<127 or c in (9,10,13) for c in s): return s.decode('latin1')
    return None
for site in (0xf48a50e8,0xf48a5790,0xf48a60bc,0xf489f274,0xf489f29c):
    off=site-BASE
    print('=== site',hex(site),'===')
    for j in range(off-0x60, off+0x30, 4):
        p=adrp_add(j)
        if p is not None:
            s=cstr(p)
            if s: print('  %#x -> %r'%(j+BASE,s[:60]))
