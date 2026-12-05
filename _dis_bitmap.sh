#!/usr/bin/env bash
cd /mnt/e/projects/SVE-2026-3546
for a in 0xf48a1a20 0xf48a2930 0xf48a2c20; do
  echo "=== $a ==="
  end=$(python3 -c "print(hex($a+0x90))")
  aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0xf4800000 \
    --start-address=$a --stop-address=$end lk_stock.bin | sed -n '5,55p'
done
