import struct
lk = open('lk_stock.bin','rb').read()
BASE = 0xf4800000
def u32(o): return struct.unpack_from('<I', lk, o)[0]
def call(at):
    w = u32(at)
    if w & 0xFC000000 != 0x94000000: return None
    v = w & 0x3FFFFFF
    if v & 0x2000000: v -= 0x4000000
    return at + (v << 2)

targets = {0xa2608:'otp_get_bit', 0xa2640:'otp_get_key', 0xa2998:'fn_a2998',
           0xa2ba8:'fn_a2ba8', 0xa33e4:'fn_a33e4'}
for at in range(0, len(lk)-3, 4):
    t = call(at)
    if t in targets:
        w0 = None
        for j in range(at-4, max(-1, at-0x40), -4):
            w = u32(j)
            if w & 0xFFE0001F == 0x52800000:
                w0 = (w >> 5) & 0xffff; break
        print('%s at %#x  w0=%s' % (targets[t], at+BASE, hex(w0) if w0 is not None else '?'))
