#!/usr/bin/env bash
set -e
cd /mnt/e/projects/SVE-2026-3546
mkdir -p _hk/keys/0 _hk/keys/4 _hk/payloads
base=https://raw.githubusercontent.com/henr1kas/Exynos/master
for f in keys/0/st1.pem keys/0/st2.pem keys/4/st1.pem keys/4/st2t.pem keys/4/st2r.pem keys/hmac.bin payloads/efuse_0.bin payloads/efuse_4.bin; do
  curl -fsSL "$base/$f" -o "_hk/$f"
  echo "ok $f"
done
ls -l _hk/keys/0 _hk/keys/4 _hk/payloads
