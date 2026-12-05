import hashlib, struct, sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

root = Path('_hk')
ef0 = (root/'payloads/efuse_0.bin').read_bytes()
ef4 = (root/'payloads/efuse_4.bin').read_bytes()
print('ef0', ef0.hex())
print('ef4', ef4.hex())

def load(p):
    return serialization.load_pem_private_key(p.read_bytes(), None)

def rsa_blob(pub):
    n = pub.public_numbers()
    return struct.pack('<I256sI4s', 256, n.n.to_bytes(256,'little'), 4, n.e.to_bytes(4,'little'))

def ec_blob(pub):
    n = pub.public_numbers()
    out = bytearray(524)
    out[20:68] = n.x.to_bytes(48,'big')
    out[88:136] = n.y.to_bytes(48,'big')
    return bytes(out)

def dig(b):
    r = {}
    for alg in ('sha1','sha224','sha256','sha384','sha512','sha3_256','sha3_512','blake2s','blake2b'):
        h = hashlib.new(alg, b).digest()
        r[alg]=h; r[alg+'_f32']=h[:32]; r[alg+'_l32']=h[-32:]
    return r

def check(name, b, target):
    for k,v in dig(b).items():
        if v == target:
            print('  MATCH', name, k)
            return True
    return False

# RSA keyset 0
k0 = load(root/'keys/0/st1.pem'); k0b = load(root/'keys/0/st2.pem')
p0 = k0.public_key(); p0b = k0b.public_key()
b0 = rsa_blob(p0); b0b = rsa_blob(p0b)
n0 = p0.public_numbers().n; e0 = p0.public_numbers().e
# EC keyset 4
k4 = load(root/'keys/4/st1.pem'); k4b = load(root/'keys/4/st2t.pem'); k4c = load(root/'keys/4/st2r.pem')
p4 = k4.public_key(); b4 = ec_blob(p4)
b4b = ec_blob(k4b.public_key()); b4c = ec_blob(k4c.public_key())

print('\n== RSA keyset0 ==')
cands0 = {
 'blob': b0, 'n': n0.to_bytes(256,'big'), 'nle': n0.to_bytes(256,'little'),
 'ne': n0.to_bytes(256,'big')+e0.to_bytes(4,'big'),
 'spki': p0.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
 'pkcs8': k0.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
 'pem': (root/'keys/0/st1.pem').read_bytes(),
}
for nm,b in cands0.items():
    if check(nm,b,ef0): pass
    else: print('  no', nm, hashlib.sha256(b).hexdigest()[:16])

print('\n== EC keyset4 ==')
cands4 = {
 'blob': b4,
 'xy': b4[20:68]+b4[88:136],
 '04xy': b'\x04'+b4[20:68]+b4[88:136],
 'first136': b4[:136],
 'spki': p4.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
 'pkcs8': k4.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
 'pem': (root/'keys/4/st1.pem').read_bytes(),
 'rawpriv': k4.private_numbers().private_value.to_bytes(48,'big'),
}
for nm,b in cands4.items():
    if check(nm,b,ef4): pass
    else: print('  no', nm, hashlib.sha256(b).hexdigest()[:16])

print('\n== bundle combos ==')
# EC bundle combos
for order in [(b4,b4b,b4c),(b4,b4b),(b4,b4c),(b4b,b4c),(b4c,b4b)]:
    for full in (True,False):
        parts=[x if full else x[:136] for x in order]
        b=b''.join(parts)
        if check('ec bundle '+str(len(order))+' full'+str(full), b, ef4): pass
# RSA bundle
for b in (b0+b0b, b0b+b0, b0[:136]+b0b[:136]):
    if check('rsa bundle', b, ef0): pass

print('\n== cross: does ef4 derive from stock? / ef0 from custom? ==')
# sanity: maybe efuse is sha256 of the *stock* counterpart
print('done')
