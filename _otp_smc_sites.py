import struct
lk = open('lk_stock.bin','rb').read()
BASE = 0xf4800000
def u32(o): return struct.unpack_from('<I', lk, o)[0]

def movz(w):  return (w & 0x7F800000) == 0x52800000
def movk(w):  return (w & 0x7F800000) == 0x72800000
def rd(w):    return w & 0x1F
def imm16(w): return (w >> 5) & 0xFFFF
def hw(w):    return (w >> 21) & 3

sites = []
for o in range(0, len(lk)-8, 4):
    a = u32(o); b = u32(o+4)
    if movz(a) and rd(a)==0 and imm16(a)==0x1014 and movk(b) and rd(b)==0 and imm16(b)==0xc200 and hw(b)==1:
        sites.append(o)

print('SMC_OTP_CONTROL sites:', len(sites))
for o in sites:
    sel = None; x2 = None
    for j in range(o+8, o+0x50, 4):
        w = u32(j)
        if sel is None and movz(w) and rd(w)==1:
            sel = imm16(w)
            k = u32(j+4)
            if movk(k) and rd(k)==1 and hw(k)==1:
                sel |= imm16(k) << 16
        if x2 is None:
            if w == 0xAA1F03E2: x2='xzr'
            elif (w & 0xFFE0FFE0) == 0xAA0003E2: x2='reg'
    print('  %#x sel=%s x2=%s' % (o+BASE, hex(sel) if sel is not None else '?', x2))
