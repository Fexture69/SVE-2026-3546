#!/usr/bin/env bash
# Read-only OTP probe: runs the exploit, prints the fused map, writes nothing.
# Phone must be in Download (Odin) mode and attached to WSL.
set -euo pipefail
cd /mnt/e/projects/SVE-2026-3546

if ! lsusb | grep -qi '04e8:685d'; then
  echo "Samsung Odin device 04e8:685d not found on the USB bus." >&2
  echo "Boot the phone to Download mode (Vol Down + Power + USB, then Vol Up)" >&2
  echo "and attach it to WSL:  usbipd attach --wsl --busid <BUSID>" >&2
  lsusb >&2
  exit 1
fi

echo "probe sha256: $(sha256sum loader_probe.bin | cut -d' ' -f1)"
python3 flash_and_fuse.py --soc s5e9945 loader_probe.bin --bundle loader/bundle.bin
