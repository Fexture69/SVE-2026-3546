import struct, subprocess, sys
lk = open('lk_stock.bin','rb').read()
BASE = 0xf4800000
def u32(o): return struct.unpack_from('<I', lk, o)[0]
def is_movz(w, reg): return (w & 0xFFE0001F) == (0x52800000 | reg)
def is_movk(w, reg): return (w & 0xFFE0001F) == (0x72800000 | reg)

# find all smc sites and the w0/w1 built before them
sites = []
for o in range(0, len(lk)-3, 4):
    if u32(o) != 0xD4000003:
        continue
    w0 = w1 = None
    for j in range(o-4, max(-1, o-0x80), -4):
        w = u32(j)
        if w1 is None and is_movz(w, 1): w1 = (w >> 5) & 0xffff
        if w0 is None and is_movz(w, 0): w0 = (w >> 5) & 0xffff
    sites.append((o, w0, w1))

# only OTP control sites
otp = [(o, w1) for o, w0, w1 in sites if w0 == 0x1014]
print('OTP sites:', len(otp))
for o, w1 in otp:
    print('  %#x w1=%s' % (o, hex(w1) if w1 is not None else '?'))

# find string refs (adrp+add) in the 0x80 bytes before each site
def signed(v, b):
    s = 1 << (b-1); return (v ^ s) - s
def adrp_add(o):
    adrp = u32(o)
    if adrp & 0x9F000000 != 0x90000000: return None
    imm = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7FFFF) << 2)
    page = (o & ~0xFFF) + (signed(imm, 21) << 12)
    for dist in range(4, 17, 4):
        add = u32(o+dist)
        if add & 0xFF000000 == 0x91000000 and (add >> 5) & 31 == adrp & 31:
            return page + (((add >> 10) & 0xFFF) << (12 if add & 0x400000 else 0))
    return None
def cstr(off):
    e = lk.find(b'\0', off)
    return lk[off:e][:70]

print('\n--- with nearby strings ---')
for o, w1 in otp:
    refs = []
    for j in range(max(0, o-0x100), o, 4):
        p = adrp_add(j)
        if p is not None and 0 <= p < len(lk):
            s = cstr(p)
            if s and all(32 <= c < 127 or c in (9,10,13) for c in s):
                refs.append(s.decode('latin1').replace('\n','\\n'))
    print('%#x w1=%s  %s' % (o, hex(w1) if w1 is not None else '?', ' | '.join(refs[-3:])))
