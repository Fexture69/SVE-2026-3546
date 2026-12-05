import struct
lk = open('lk_stock.bin','rb').read()
BASE = 0xf4800000
def u32(o): return struct.unpack_from('<I', lk, o)[0]
def cstr(v):
    o = v - BASE
    if not (0 <= o < len(lk)): return None
    e = lk.find(b'\0', o)
    s = lk[o:e]
    if s and all(32 <= c < 127 or c in (9,10,13) for c in s):
        return s.decode('latin1')
    return None
for a in (0xf4995dd3,0xf498b818,0xf497587a,0xf496770e,0xf4964b6c,0xf498db2c,0xf495439d,0xf4957820):
    print(hex(a), repr(cstr(a)))

# callers of check_otp_input 0xf489f210
def call(at):
    w = u32(at)
    if w & 0xFC000000 != 0x94000000: return None
    v = w & 0x3FFFFFF
    if v & 0x2000000: v -= 0x4000000
    return at + (v << 2)
print('--- callers of check_otp_input ---')
for at in range(0, len(lk)-3, 4):
    if call(at) == 0x9f210:
        # find w0 just before
        w0=None
        for j in range(at-4, max(-1,at-0x40), -4):
            w=u32(j)
            if (w & 0xFFE0001F)==0x52800000 and (w&0x1f)==0:
                w0=(w>>5)&0xffff; break
        print('  %#x w0=%s' % (at+BASE, hex(w0) if w0 is not None else '?'))
