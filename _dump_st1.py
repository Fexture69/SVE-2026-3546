import hashlib, sys
sys.path.insert(0, 'signer')
import cs
from pathlib import Path
target = bytes.fromhex('43c88ab6aa5835c00372ea3515478b0655854b6938c9826102e33139d515b612')
k = cs._ec(Path('signer/keys/4/st1.pem'))
pub = k.public_key().public_numbers()
x = pub.x.to_bytes(48, 'big'); y = pub.y.to_bytes(48, 'big')
forms = {
    '04xy': b'\x04' + x + y,
    '02x': b'\x02' + x,
    '03x': b'\x03' + x,
    'xy': x + y,
    'x': x, 'y': y,
    'xy_le': x[::-1] + y[::-1],
    'len+xy': len(x+y).to_bytes(4,'little') + x + y,
    'len+04xy': len(b'\x04'+x+y).to_bytes(4,'little') + b'\x04' + x + y,
    'xy+len': x + y + len(x+y).to_bytes(4,'little'),
}
for nm, b in forms.items():
    for alg in ('sha256','sha512','sha384','sha3_256'):
        h = getattr(hashlib, alg)(b).digest()
        if h[:32] == target or h == target:
            print('MATCH', nm, alg)
    print(f'{nm:12} {hashlib.sha256(b).hexdigest()[:16]}')
print('target      ', target.hex()[:16])
