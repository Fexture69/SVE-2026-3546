import struct, sys
from pathlib import Path
sys.path.insert(0,'signer')
import signer
BL = Path('/mnt/e/projects/SAMFW.COM_SM-S926B_INS_S926BXXUIEZJB_fac (1)/BL_S926BXXUIEZJB_S926BXXUIEZJB_MQB116285047_REV00_user_low_ship_MULTI_CERT.tar.md5')
layout, imgs = signer.load_stock(BL,'s5e9945')
sb = imgs['sboot.bin']
el3 = sb[0x619000:0x699000]
Path('el3_mon.bin').write_bytes(el3)
print('el3 size',hex(len(el3)))
def u32(d,o): return struct.unpack_from('<I',d,o)[0]
# movz/movk pairs building 0xC2001014 into w0
hits=[]
for o in range(0,len(el3)-8,4):
    w0=u32(el3,o); w1=u32(el3,o+4)
    if w0&0xFFE0001F==0x52800000 and (w0>>5)&0xFFFF==0x1014 and (w0&31)==0:
        if w1&0xFFE0001F==0xF2800000 and (w1>>5)&0xFFFF==0xc200 and (w1&31)==0:
            hits.append(o)
print('0xC2001014 sites in el3:',[hex(h) for h in hits])
# also search raw bytes of the movz/movk encoding
pat = struct.pack('<I',0x52820280)+struct.pack('<I',0x72b84000)
print('raw pattern sites',[hex(i) for i in range(len(el3)) if el3.startswith(pat,i)][:10])
