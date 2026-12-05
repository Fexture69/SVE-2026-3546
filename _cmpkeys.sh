#!/usr/bin/env bash
set -euo pipefail
cd /mnt/e/projects/SVE-2026-3546
for f in signer/keys/4/st1.pem signer/keys/4/st2r.pem signer/keys/4/st2t.pem signer/keys/avb.pem signer/keys/avb.pubkey signer/keys/hmac.bin; do
  a=$(git show HEAD:"$f" 2>/dev/null | tr -d '\r' | sha256sum | cut -d' ' -f1)
  b=$(tr -d '\r' < "$f" | sha256sum | cut -d' ' -f1)
  if [ "$a" = "$b" ]; then s=SAME; else s=DIFF; fi
  echo "$f HEAD=$a WORK=$b $s"
done
