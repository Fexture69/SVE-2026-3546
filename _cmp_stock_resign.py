import hashlib, hmac, zlib, sys
from pathlib import Path
sys.path.insert(0, 'signer')
import cs, signer

hm = Path('signer/keys/hmac.bin').read_bytes()
ef4 = Path('_hk/payloads/efuse_4.bin').read_bytes()

def ctx_from_fld(path):
    fld = Path(path).read_bytes()
    size = int.from_bytes(fld[0:4], 'little') * 512
    foot = size - cs.ST1_FOOTER
    st1 = fld[foot+1288:foot+1288+524]
    cert_hmac = fld[foot+1812:foot+1844]
    auth_hash = hmac.new(hm, st1[:136], hashlib.sha512).digest()[:32]
    auth_context = bytes(a ^ b for a, b in zip(hm, auth_hash))
    return st1, cert_hmac, auth_hash, auth_context

# stock fld from tar
BL = Path('/mnt/e/projects/SAMFW.COM_SM-S926B_INS_S926BXXUIEZJB_fac (1)/BL_S926BXXUIEZJB_S926BXXUIEZJB_MQB116285047_REV00_user_low_ship_MULTI_CERT.tar.md5')
layout, imgs = signer.load_stock(BL, 's5e9945')
stock = imgs['fld.bin']
size = int.from_bytes(stock[0:4], 'little') * 512
foot = size - cs.ST1_FOOTER
st1 = stock[foot+1288:foot+1288+524]
cert_hmac = stock[foot+1812:foot+1844]
ah = hmac.new(hm, st1[:136], hashlib.sha512).digest()[:32]
ac = bytes(a ^ b for a, b in zip(hm, ah))
print('STOCK  auth_hash', ah.hex())
print('STOCK  auth_ctx ', ac.hex())
print('STOCK  cert_hmac', cert_hmac.hex())
print('STOCK  == efuse4', ac == ef4)
print('STOCK  crc', hex(zlib.crc32(ac) & 0xffffffff))

st1r, ch2, ahr, acr = ctx_from_fld('images_signed/fld.bin')
print('\nRESIGN auth_hash', ahr.hex())
print('RESIGN auth_ctx ', acr.hex())
print('RESIGN == efuse4', acr == ef4)
print('RESIGN crc', hex(zlib.crc32(acr) & 0xffffffff))
print('stock st1[:136] == resign st1[:136]', st1[:136] == st1r[:136])
