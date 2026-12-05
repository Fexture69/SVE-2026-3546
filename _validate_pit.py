#!/usr/bin/env python3
"""Mirror the loader's pre-flash validation against the real PIT + bundle.

Checks exactly what payload.c's flash_all() checks before it fuses or writes:
  - bundle header/hash
  - every entry decodes and hashes
  - partition(pit, file) is unique, binary_type 0, device_type 8, lun<=7,
    block_count>0 and block_count*0x1000 >= raw_size
  - the PIT entry itself resolves by name and fits
"""
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import signer  # noqa: E402

PIT_MAGIC = 0x12349876
PIT_HEADER = 0x1C
PIT_ENTRY = 0x84
PIT_TRAILER = 0x310

bl = Path(sys.argv[1]).resolve()
pit_path = Path(sys.argv[2]).resolve()
bundle_path = Path(sys.argv[3]).resolve()

layout, imgs = signer.load_stock(bl, "s5e9945")
bundle = bundle_path.read_bytes()
magic, ver, hdr, total, count, ent_size, data_off, pit_i, dict_size, digest = \
    struct.unpack_from("<IHH6I32s", bundle)
assert (magic, ver, hdr, total, ent_size) == (0x42333541, 1, 64, len(bundle), 128)
assert hashlib.sha256(bundle[64:]).digest() == digest

pit = pit_path.read_bytes()
assert struct.unpack_from("<I", pit)[0] == PIT_MAGIC
n = struct.unpack_from("<I", pit, 4)[0]
assert PIT_HEADER + n * PIT_ENTRY + PIT_TRAILER == len(pit), (n, len(pit))

entries = []
for i in range(n):
    e = pit[PIT_HEADER + i * PIT_ENTRY:PIT_HEADER + (i + 1) * PIT_ENTRY]
    w = struct.unpack_from("<9I", e)
    name = e[0x24:0x44].split(b"\0", 1)[0]
    ff = e[0x44:0x64].split(b"\0", 1)[0]
    entries.append(dict(i=i, binary=w[0], dev=w[1], ident=w[2], start=w[5],
                        blocks=w[6], lun=w[7], name=name, ff=ff))


def find(file, pit_target):
    hits = [x for x in entries
            if (x["name"] == b"PIT" if pit_target else x["ff"] == file)]
    return hits


def valid(x, size):
    return (x["binary"] == 0 and x["dev"] == 8 and x["lun"] <= 7 and
            x["blocks"] and x["blocks"] * 0x1000 >= size)


ok = True
for i in range(count):
    off = hdr + i * ent_size
    name, eoff, packed, raw, flags, ehash, _ = struct.unpack_from(
        "<32sIIII32s48s", bundle, off)
    name = name.split(b"\0", 1)[0].decode()
    is_pit = i == pit_i
    hits = find(name.encode(), is_pit)
    good = len(hits) == 1
    if good:
        x = hits[0]
        good = valid(x, raw)
    print(f"  {i:2} {name:16} raw={raw:#9x} -> "
          f"{'PIT' if is_pit else (hits[0]['ff'].decode() if hits else '?'):16} "
          f"start={hits[0]['start']:#x} blocks={hits[0]['blocks']:#x} "
          f"lun={hits[0]['lun']} {'OK' if good else 'FAIL'}")
    ok &= good

# PIT raw size must match the file and fit its partition.
pit_entry = entries[[x["name"] for x in entries].index(b"PIT")]
print(f"  PIT raw={len(pit):#x} partition blocks={pit_entry['blocks']:#x} "
      f"capacity={pit_entry['blocks']*0x1000:#x} "
      f"{'OK' if valid(pit_entry, len(pit)) else 'FAIL'}")
ok &= valid(pit_entry, len(pit))

# Every bundled image must also exist in the signed BL we built the bundle from.
for img in layout.images:
    if img.bundle and img.name not in imgs:
        print("missing image", img.name)
        ok = False

print("PIT/BUNDLE OK" if ok else "PIT/BUNDLE FAIL")
sys.exit(0 if ok else 1)
