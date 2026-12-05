#!/usr/bin/env bash
set -euo pipefail
cd /mnt/e/projects/SVE-2026-3546
BL="/mnt/e/projects/SAMFW.COM_SM-S926B_INS_S926BXXUIEZJB_fac (1)/BL_S926BXXUIEZJB_S926BXXUIEZJB_MQB116285047_REV00_user_low_ship_MULTI_CERT_RESIGNED.tar.md5"
python3 _validate_pit.py "$BL" device_RESIGNED.pit loader/bundle.bin
echo "--- bundle decode ---"
python3 _verify_bundle.py "$BL" 2>&1 | tail -4
