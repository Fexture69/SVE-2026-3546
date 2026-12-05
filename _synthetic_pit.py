#!/usr/bin/env python3
"""Build a synthetic, attacker-signed PIT and run bundle.py against it.

This exercises the whole offline pipeline (layout -> bundle -> loader build)
without a device.  The PIT is NOT for flashing; it only proves the code path.
"""
import math
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import cs  # noqa: E402
import signer  # noqa: E402

BL = HERE / "BL_s5e9945_CUSTOM.tar.md5"
PIT = HERE / "_synthetic.pit"
PIT_MAGIC = 0x12349876
PIT_HEADER = 0x1C
PIT_ENTRY = 0x84
PIT_TRAILER = 0x310
INFO = 0x100
FOOT = 0x210

layout, imgs = signer.load_stock(BL, "s5e9945")
signer.check(imgs, layout)
keys = cs.Keys.load(HERE / "signer" / "keys")
bl_info = cs.signer_info(imgs[layout.key_image])

# Names the bundle needs: every bundled image, then PIT, then the runtime
# scratch partitions the host uses.
names = [i.name for i in layout.images if i.bundle] + ["PIT", "UL_KEYS", "BOOT"]
sizes = {i.name: len(imgs[i.name]) for i in layout.images if i.bundle}
sizes["PIT"] = 0x1000
sizes["UL_KEYS"] = 0x100000
sizes["BOOT"] = 0x100000

count = len(names)
end = PIT_HEADER + count * PIT_ENTRY
total = end + PIT_TRAILER
pit = bytearray(total)
struct.pack_into("<II", pit, 0, PIT_MAGIC, count)

block = 0x1000
for index, name in enumerate(names):
    blocks = math.ceil(sizes.get(name, 0x1000) / 0x1000) + 8
    off = PIT_HEADER + index * PIT_ENTRY
    struct.pack_into("<9I", pit, off, 0, 8, index, 0, 0, block, blocks, 0, 0)
    pit[off + 0x24:off + 0x44] = name.encode().ljust(32, b"\0")
    pit[off + 0x44:off + 0x64] = name.encode().ljust(32, b"\0")
    block += blocks + 0x100

# Copy the SignerVer03 info block (product/keyset) from fld.bin.
fld = imgs[layout.key_image]
info = fld[len(fld) - PIT_TRAILER:len(fld) - FOOT]
assert info[:11] == b"SignerVer03", info[:16]
pit[end:end + INFO] = info

# ST2 footer: rollback, image_type=4, kind=1 (ree), key_index=0, zero sig.
foot = total - FOOT
struct.pack_into("<IIII", pit, foot, 18, 4, 1, 0)
cs.sign_st2(pit, keys, "ree", False, 18, 4)
cs.verify_st2(pit, keys.ree.public_key(), "ree", False, 4)
PIT.write_bytes(pit)
print(f"synthetic PIT {total:#x} bytes, {count} entries, "
      f"product={bl_info['product']} keyset={bl_info['keyset']}")

subprocess.run([
    sys.executable, str(HERE / "loader" / "bundle.py"), "--soc", "s5e9945",
    str(BL), str(PIT), str(HERE / "loader" / "bundle.bin"),
    str(HERE / "loader" / "bundle_expected.h"),
], check=True)
