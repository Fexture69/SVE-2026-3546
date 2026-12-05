import struct
lk=open('lk_stock.bin','rb').read()
BASE=0xf4800000
def u32(o): return struct.unpack_from('<I',lk,o)[0]
def signed(v,b):
    s=1<<(b-1); return (v^s)-s
def adrp_add(o):
    x=u32(o)
    if x&0x9F000000!=0x90000000: return None
    rd=x&31
    imm=((x>>29)&3)|(((x>>5)&0x7FFFF)<<2)
    page=(o&~0xFFF)+(signed(imm,21)<<12)
    for d in range(4,17,4):
        add=u32(o+d)
        if add&0xFF000000==0x91000000 and (add>>5)&31==rd:
            return page+(((add>>10)&0xFFF)<<(12 if add&0x40000000 else 0))
    return None
for name,fo in (('ROM prog start',0x18aa43),('USE prog start',0x178d53)):
    print('===',name,'str@',hex(fo+BASE),'===')
    for o in range(0,len(lk)-4,4):
        if adrp_add(o)==fo:
            print('  xref',hex(o+BASE))
