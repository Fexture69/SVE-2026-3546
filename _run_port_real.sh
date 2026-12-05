#!/usr/bin/env bash
set -euo pipefail
cd /mnt/e/projects/SVE-2026-3546
BL="/mnt/e/projects/SAMFW.COM_SM-S926B_INS_S926BXXUIEZJB_fac (1)/BL_S926BXXUIEZJB_S926BXXUIEZJB_MQB116285047_REV00_user_low_ship_MULTI_CERT.tar.md5"
bash port_s5e9945.sh "$BL" device.pit
