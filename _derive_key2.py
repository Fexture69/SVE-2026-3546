import hashlib, sys
sys.path.insert(0, 'signer')
import cs
from pathlib import Path
target = bytes.fromhex('43c88ab6aa5835c00372ea3515478b0655854b6938c9826102e33139d515b612')
keys = cs.Keys.load(Path('signer/keys'))
for kname, k in [('st1', keys.st1), ('tee', keys.tee), ('ree', keys.ree)]:
    blob = cs.pub_blob(k)
    found = False
    for a in range(len(blob)):
        for b in range(a + 1, len(blob) + 1):
            if hashlib.sha256(blob[a:b]).digest() == target:
                print('MATCH', kname, 'blob slice', hex(a), hex(b)); found = True
    # also hash of blob with prefixes zeroed variants
    print(kname, 'slice-scan done', 'found' if found else 'no')
