#!/usr/bin/env bash
cd /mnt/e/projects/SVE-2026-3546
for a in 0xf48a50c0 0xf48a5760 0xf48a6090; do
  echo "=== $a ==="
  aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0xf4800000 \
    --start-address=$a --stop-address=$(printf '0x%x' $((a+0x60))) lk_stock.bin | sed -n '5,45p'
done
