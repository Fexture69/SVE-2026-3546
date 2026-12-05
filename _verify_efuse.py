import hashlib, hmac, sys, zlib
from pathlib import Path
sys.path.insert(0, 'signer')
import cs

root = Path('_hk')
ef4 = (root/'payloads/efuse_4.bin').read_bytes()
hm = (root/'keys/hmac.bin').read_bytes()

keys = cs.Keys.load(Path('signer/keys'))
blob = cs.pub_blob(keys.st1)
assert hm == keys.hmac_key

auth_hash = hmac.new(hm, blob[:136], hashlib.sha512).digest()[:32]
auth_context = bytes(a ^ b for a, b in zip(hm, auth_hash))
print('auth_hash    ', auth_hash.hex())
print('auth_context ', auth_context.hex())
print('efuse_4      ', ef4.hex())
print('context==efuse4', auth_context == ef4)
print('hmac_key == context XOR hash', bytes(a^b for a,b in zip(auth_context, auth_hash)) == hm)
print('CRC32(context) = 0x%08X' % (zlib.crc32(auth_context) & 0xffffffff), 'expected 0x8C53BDC3')

# Now verify the actual resigned fld.bin carries this HMAC and key
fld = Path('images_signed/fld.bin').read_bytes()
size = int.from_bytes(fld[0:4], 'little') * 512
foot = size - cs.ST1_FOOTER
st1 = fld[foot+1288:foot+1288+524]
cert_hmac = fld[foot+1812:foot+1844]
print('\nresigned fld size', hex(size), 'foot', hex(foot))
print('cert st1 blob[:136] == signer blob[:136]:', st1[:136] == blob[:136])
print('cert HMAC field      ', cert_hmac.hex())
print('expected auth_hash   ', auth_hash.hex())
print('cert HMAC == auth_hash', cert_hmac == auth_hash)
print('context XOR certHMAC == hmac_key', bytes(a^b for a,b in zip(auth_context, cert_hmac)) == hm)
print('CRC32(cert HMAC) = 0x%08X' % (zlib.crc32(cert_hmac) & 0xffffffff))
