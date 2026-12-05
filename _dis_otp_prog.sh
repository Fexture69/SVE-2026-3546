#!/usr/bin/env bash
cd /mnt/e/projects/SVE-2026-3546
echo "=== ROM key program fn 0xf4824304 ==="
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0xf4800000 \
  --start-address=0xf4824304 --stop-address=0xf4824460 lk_stock.bin | sed -n '5,140p'
echo "=== USE key program fn 0xf4824790 ==="
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0xf4800000 \
  --start-address=0xf4824790 --stop-address=0xf48248b0 lk_stock.bin | sed -n '5,120p'
