#!/usr/bin/env bash
set -e
cd /mnt/e/projects/SVE-2026-3546
python3 signer/signer.py check BL_s5e9945_CUSTOM.tar.md5 --keys signer/keys --soc s5e9945 > /tmp/check.json
python3 - <<'PY'
import json
d=json.load(open('/tmp/check.json'))
print('ok', d['ok'], 'version', d['version'])
for n,i in d['images'].items():
    print(f"  {n:16} {i['size']:#9x} {i['sha256'][:16]} {i.get('avb','')}")
PY
echo '--- D2 patch byte ---'
python3 - <<'PY'
import sys
sys.path.insert(0,'signer')
import signer
layout, imgs = signer.load_stock(__import__('pathlib').Path('BL_s5e9945_CUSTOM.tar.md5'),'s5e9945')
lk = layout.lk(imgs)
off = 0x6ca20
print('LK+%#x =' % off, lk[off:off+4].hex(), '(expect 1f2003d5 NOP)')
print('tag', lk[0x17c601:0x17c609])
PY
