import struct
lk=open('lk_stock.bin','rb').read()
BASE=0xf4800000
def u32(o): return struct.unpack_from('<I',lk,o)[0]
def signed(v,b):
    s=1<<(b-1); return (v^s)-s
# find bl to otp_get_bit 0xf48a2608
tgt=0xf48a2608
print('--- otp_get_bit call sites ---')
for o in range(0,len(lk)-4,4):
    w=u32(o)
    if w&0xFC000000!=0x94000000: continue
    imm=w&0x3FFFFFF
    if imm&0x2000000: imm-=0x4000000
    a=(o+BASE)+imm*4
    if a==tgt:
        # look back for mov w0,#imm
        sel=None
        for j in range(o-4,o-40,-4):
            x=u32(j)
            if x&0x7F800000==0x52800000 and (x&31)==0:
                sel=(x>>5)&0xFFFF
                if u32(j+4)&0x7F800000==0x72800000 and (u32(j+4)&31)==0:
                    sel|=(u32(j+4)>>5)&0xFFFF<<16
                break
            if x&0x7F800000==0x72800000 and (x&31)==0:
                sel=((x>>5)&0xFFFF)<<16
                break
        print('  %#x sel=%s'%(o+BASE, hex(sel) if sel is not None else '?'))
