#!/usr/bin/env bash
# One-shot s5e9945 port pipeline: re-sign BL+PIT, then resolve offsets and
# build the loader bundle.  Stops before anything touches the device.
#
#   ./port_s5e9945.sh BL.tar.md5 device.pit
#
# Outputs (next to the inputs):
#   <BL>_RESIGNED.tar.md5   <PIT>_RESIGNED.pit
#   offsets.py  loader_profile.h  link.ld  loader.bin  loader.elf
#   loader/bundle.bin  loader/bundle_expected.h
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

(( $# == 2 )) || { echo "usage: $0 BL.tar.md5 device.pit" >&2; exit 2; }
bl="$(realpath -- "$1")"
pit="$(realpath -- "$2")"
[[ -f "$bl"  ]] || { echo "missing BL: $bl" >&2; exit 2; }
[[ -f "$pit" ]] || { echo "missing PIT: $pit" >&2; exit 2; }

root="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd -- "$root"

bl_out="${bl%.tar.md5}_RESIGNED.tar.md5"
pit_out="${pit%.pit}_RESIGNED.pit"

echo "== 1/2 sign BL + PIT =="
python3 sign_bl.py --soc s5e9945 "$bl" "$pit" --force

echo "== 2/2 resolve + bundle + build =="
bash build_loader.sh --soc s5e9945 "$bl_out" "$pit_out"

echo
echo "== result =="
grep -E '^(CB_OFF|CTL_LEN|WALK_LEN|CODE_ADDR|CODE_MAX|PACK_MAX|RESULT_OK) ' offsets.py
ls -l loader.bin loader/bundle.bin
echo
echo "Next: flash with  ./flash_and_fuse.py --soc s5e9945"
echo "This FUSES KEY2 (irreversible). Do not run until the checks above look right."
