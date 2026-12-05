import hashlib, sys, itertools
sys.path.insert(0, 'signer')
import cs, signer
from pathlib import Path
from cryptography.hazmat.primitives import serialization

BL = Path('/mnt/e/projects/SAMFW.COM_SM-S926B_INS_S926BXXUIEZJB_fac (1)/BL_S926BXXUIEZJB_S926BXXUIEZJB_MQB116285047_REV00_user_low_ship_MULTI_CERT.tar.md5')
layout, imgs = signer.load_stock(BL, 's5e9945')
fld = imgs['fld.bin']
size = int.from_bytes(fld[0:4], 'little') * 512
foot = size - cs.ST1_FOOTER
stock = bytes(fld[foot+1288:foot+1288+524])

keys = cs.Keys.load(Path('signer/keys'))
att = cs.pub_blob(keys.st1)

efuse0 = bytes.fromhex('be968e977eadcec7a2c8411ca13a6a5600f34fcd37724de4505809ad4d7d95d3')
efuse4 = bytes.fromhex('43c88ab6aa5835c00372ea3515478b0655854b6938c9826102e33139d515b612')

def forms(blob):
    x = blob[20:68]; y = blob[88:136]
    d = {
        'blob524': blob,
        'first136': blob[:136],
        'xy': x+y, 'yx': y+x,
        '04xy': b'\x04'+x+y, '02x': b'\x02'+x, '03x': b'\x03'+x,
        'x': x, 'y': y,
        'blob136_strip': blob[:136].replace(b'\x00', b''),
        'xy_strip': (x+y).replace(b'\x00', b''),
        'nonzero136': bytes(c for c in blob[:136] if c),
    }
    return d

def digests(b):
    out = {}
    for alg in ('sha1','sha224','sha256','sha384','sha512','sha3_256','sha3_512','blake2s','blake2b'):
        h = hashlib.new(alg, b).digest()
        out[alg] = h
        out[alg+'_first32'] = h[:32]
        out[alg+'_last32'] = h[-32:]
    return out

sforms = forms(stock)
aforms = forms(att)
print('stock first136', stock[:136].hex())
print('att   first136', att[:136].hex())

# 1) named forms
for name in sforms:
    sd = digests(sforms[name]); ad = digests(aforms[name])
    for k in sd:
        if sd[k] == efuse0 or ad[k] == efuse4:
            print('FORM MATCH', name, k, 'stock' if sd[k]==efuse0 else '', 'att' if ad[k]==efuse4 else '')

# 2) DER / PEM
priv = keys.st1
spki = priv.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
pkcs8 = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
pem = priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
rawpriv = priv.private_numbers().private_value.to_bytes(48,'big')
for nm, b in [('spki',spki),('pkcs8',pkcs8),('pem',pem),('rawpriv',rawpriv)]:
    for k,v in digests(b).items():
        if v == efuse4:
            print('ATT DER MATCH', nm, k)
    print(nm, 'sha256', hashlib.sha256(b).hexdigest()[:16])

# 3) exhaustive contiguous slice scan, sha256/sha512first/last, both blobs
def scan(blob, target, label):
    n = len(blob)
    for a in range(n):
        for b in range(a+1, n+1):
            s = blob[a:b]
            if hashlib.sha256(s).digest() == target:
                print('SLICE sha256', label, hex(a), hex(b)); return (a,b,'sha256')
            h512 = hashlib.sha512(s).digest()
            if h512[:32] == target:
                print('SLICE sha512first', label, hex(a), hex(b)); return (a,b,'sha512first')
            if h512[-32:] == target:
                print('SLICE sha512last', label, hex(a), hex(b)); return (a,b,'sha512last')
    return None

r0 = scan(stock, efuse0, 'stock')
r4 = scan(att, efuse4, 'att')
print('scan stock ->', r0)
print('scan att   ->', r4)
