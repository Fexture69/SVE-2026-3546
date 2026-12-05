import math, collections, struct
lk = open('lk_stock.bin','rb').read()
sb = open('sboot_full.bin','rb').read()
el = open('el3_mon.bin','rb').read()

for name, data in (('lk', lk), ('sboot_full', sb), ('el3_mon', el)):
    for pat in (b'KEY2', b'key2', b'KEY_2', b'KEY 2'):
        i = data.find(pat)
        if i >= 0:
            print(name, pat, 'at', hex(i))

print('--- el3 entropy per 64K ---')
for base in range(0, len(el), 0x10000):
    b = el[base:base+0x10000]
    if not b: break
    c = collections.Counter(b)
    H = -sum((n/len(b))*math.log2(n/len(b)) for n in c.values())
    print('%#07x H=%.2f nz=%d' % (base, H, sum(1 for x in b if x)))

# find OTP SMC sites in sboot_full and their selectors
def u32(o): return struct.unpack_from('<I', sb, o)[0]
def movz(w): return (w & 0x7F800000) == 0x52800000
def movk(w): return (w & 0x7F800000) == 0x72800000
def rd(w): return w & 0x1F
def imm16(w): return (w >> 5) & 0xFFFF
def hw(w): return (w >> 21) & 3
regions = [('EPBL',0x0,0x16000),('BL2',0x96000,0x16b000),('DTB',0x215000,0x217000),
           ('LK',0x219000,0x619000),('EL3',0x619000,0x699000)]
def region(o):
    for n,a,b in regions:
        if a <= o < b: return n
    return 'other'
print('--- OTP SMC sites in sboot_full ---')
for o in range(0, len(sb)-8, 4):
    a=u32(o); b=u32(o+4)
    if movz(a) and rd(a)==0 and imm16(a)==0x1014 and movk(b) and rd(b)==0 and imm16(b)==0xc200 and hw(b)==1:
        sel=None
        for j in range(o+8,o+0x50,4):
            w=u32(j)
            if movz(w) and rd(w)==1:
                sel=imm16(w); k=u32(j+4)
                if movk(k) and rd(k)==1 and hw(k)==1: sel|=imm16(k)<<16
                break
        print(' ', region(o), hex(o), 'sel=', hex(sel) if sel is not None else '?')
