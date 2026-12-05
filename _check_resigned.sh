#!/usr/bin/env bash
set -euo pipefail
cd /mnt/e/projects/SVE-2026-3546
B=BL_S926BXXUIEZJB_S926BXXUIEZJB_MQB116285047_REV00_user_low_ship_MULTI_CERT.tar.md5
R="${B%.tar.md5}_RESIGNED.tar.md5"
python3 _verify_bundle.py "$B/$R"
python3 signer/check.py --soc s5e9945 "$B/$R"
