#!/usr/bin/env bash
set -euo pipefail
cd /mnt/e/projects/SVE-2026-3546
B=BL_S926BXXUIEZJB_S926BXXUIEZJB_MQB116285047_REV00_user_low_ship_MULTI_CERT.tar.md5
bash port_s5e9945.sh "$B/$B" _synthetic.pit
