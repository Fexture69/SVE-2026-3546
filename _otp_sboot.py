import struct
sb = open('sboot_full.bin','rb').read()
def u32(o): return struct.unpack_from('<I', sb, o)[0]
def is_movz(w, reg): return (w & 0xFFE0001F) == (0x52800000 | reg)

# region map (file offsets in sboot_full.bin)
regions = [('EPBL',0x0,0x16000),('BL2',0x96000,0x16b000),('DTB',0x215000,0x217000),
           ('LK',0x219000,0x619000),('EL3',0x619000,0x699000)]

def region(o):
    for n,a,b in regions:
        if a <= o < b: return n
    return 'other'

sites=[]
for o in range(0,len(sb)-3,4):
    if u32(o)!=0xD4000003: continue
    w0=w1=None
    for j in range(o-4,max(-1,o-0x80),-4):
        w=u32(j)
        if w1 is None and is_movz(w,1): w1=(w>>5)&0xffff
        if w0 is None and is_movz(w,0): w0=(w>>5)&0xffff
    if w0==0x1014:
        sites.append((o,w1))
from collections import Counter
print('total OTP smc sites',len(sites))
byreg=Counter(region(o) for o,_ in sites)
print('by region',dict(byreg))
for o,w1 in sites:
    r=region(o)
    if r!='LK':
        print(r,hex(o),'w1=',hex(w1) if w1 is not None else '?')
print('--- selectors seen ---')
print(sorted(set(w1 for _,w1 in sites if w1 is not None)))
