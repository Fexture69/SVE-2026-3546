import sys, struct, hmac, hashlib, zlib
from pathlib import Path
sys.path.insert(0, 'signer')
import cs, signer

BL = Path('BL_s5e9945_CUSTOM.tar.md5')
layout, imgs = signer.load_stock(BL, 's5e9945')
keys = cs.Keys.load(Path('signer/keys'))

# 1) KEY2 auth context from the actual resigned fld.bin ST1 blob
fld = imgs['fld.bin']
size = int.from_bytes(fld[0:4],'little')*512
foot = size - cs.ST1_FOOTER
st1 = fld[foot+1288:foot+1288+524]
cert_hmac = fld[foot+1812:foot+1844]
blob = cs.pub_blob(keys.st1)
auth_hash = hmac.new(keys.hmac_key, blob[:136], hashlib.sha512).digest()[:32]
auth_context = bytes(a^b for a,b in zip(keys.hmac_key, auth_hash))
payload_key = bytes.fromhex('43c88ab6aa5835c00372ea3515478b0655854b6938c9826102e33139d515b612')
print('ST1 blob == attacker key :', st1[:136] == blob[:136])
print('cert HMAC == auth_hash   :', cert_hmac == auth_hash)
print('auth_context == payload  :', auth_context == payload_key)
print('CRC32(auth_context)      : 0x%08X (expect 0x8C53BDC3)' % (zlib.crc32(auth_context)&0xffffffff))

# 2) PIT signature + metadata
pit = Path('device_RESIGNED.pit').read_bytes()
info = cs.verify_st2(pit, keys.ree.public_key(), 'ree', False, layout.signing_type)
print('PIT ST2 verify           :', info)
# product/keyset from PIT trailer (0x1c header + entries*0x84, then trailer)
def text(b,o,n): return b[o:o+n].split(b'\0',1)[0].decode(errors='replace')
entries = struct.unpack_from('<I', pit, 4)[0]
trailer = 0x1C + entries * 0x84
print('PIT magic                :', hex(struct.unpack_from('<I',pit)[0]))
print('PIT entries              :', entries)
print('PIT product              :', text(pit, trailer + 0x50, 0x20))
print('PIT keyset               :', text(pit, trailer + 0x70, 0x10))

# 3) keystorage AVB keys
ks = imgs['keystorage.bin']
found = cs.replace_avb_keys(bytearray(ks), keys.avb_pub)
print('keystorage AVB slots     :', len(found), 'all match avb.pubkey:',
      all(ks[o:o+len(keys.avb_pub)] == keys.avb_pub for o in found))
