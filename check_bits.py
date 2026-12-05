#!/usr/bin/env python3
"""Validate remaining profile details before writing s5e9945.json."""
import re
import struct
import sys
import tarfile
from pathlib import Path

import lz4.frame

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import cs  # noqa: E402

ST1_FOOTER = 2360


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def load(path):
    with tarfile.open(path, "r:*") as tar:
        out = {}
        for item in tar.getmembers():
            if item.isfile() and item.name.endswith(".lz4"):
                out[item.name.removesuffix(".lz4")] = lz4.frame.decompress(
                    tar.extractfile(item).read())
        return out


PATTERN = re.compile(
    rb"(?<![A-Z0-9])[A-Z][0-9]{3}[A-Z][A-Z0-9]{8}(?![A-Z0-9])")


def main():
    images = load(Path(sys.argv[1]))
    fld = images["fld.bin"]
    foot = u32(fld, 0) * 512 - ST1_FOOTER
    image_type = u32(fld, foot + 28)
    tee_blob = bytes(fld[foot + 100:foot + 624])
    ree_blob = bytes(fld[foot + 624:foot + 1148])
    keys = {"tee": cs.pub_key(tee_blob), "ree": cs.pub_key(ree_blob)}

    print("== fld inner tee parts ==")
    for start, end in [(0x1000, 0x10000), (0x10000, 0x2c000),
                       (0x1000, 0x2c000)]:
        try:
            rec = cs.verify_st2(fld[start:end], keys["tee"], "tee", False,
                                image_type)
            print(f"  [{start:#x}..{end:#x}] OK rb={rec['rollback']}")
        except Exception as exc:
            print(f"  [{start:#x}..{end:#x}] {exc}")

    print("== tzar/tzsw inner tee parts ==")
    for name, end in (("tzar.img", 0x580000), ("tzsw.img", 0x180000)):
        data = images[name]
        try:
            rec = cs.verify_st2(data[:end], keys["tee"], "tee", False,
                                image_type)
            print(f"  {name} [0..{end:#x}] OK rb={rec['rollback']}")
        except Exception as exc:
            print(f"  {name} [0..{end:#x}] {exc}")

    print("== keystorage inner tee + AVB key replacement ==")
    ks = images["keystorage.bin"][:0x4000]
    try:
        rec = cs.verify_st2(ks, keys["tee"], "tee", False, image_type)
        print(f"  [0..0x4000] OK rb={rec['rollback']}")
    except Exception as exc:
        print(f"  [0..0x4000] {exc}")
    try:
        attacker = cs.Keys.load(HERE / "signer" / "keys")
        body = bytearray(ks)
        offsets = cs.replace_avb_keys(body, attacker.avb_pub)
        fw = cs.provision_fw_key(body, cs.pub_blob(attacker.ree))
        print(f"  replace_avb_keys at {[hex(o) for o in offsets]} "
              f"firmware_key at {fw:#x}")
    except Exception as exc:
        print(f"  avb key replacement failed: {exc}")

    print("== firmware version matches per image ==")
    for name in sorted(images):
        found = {m.decode("ascii") for m in PATTERN.findall(images[name])}
        print(f"  {name}: {sorted(found)}")

    print("== ssp ST1 ==")
    ssp = images["ssp.img"]
    size = u32(ssp, 0) * 512
    for label, k in (("stock", None), ("attacker", attacker)):
        try:
            rec = cs.verify_st1(ssp[:size], k, image_type)
            print(f"  {label}: OK rb={rec['rollback']}")
        except Exception as exc:
            print(f"  {label}: {exc}")


if __name__ == "__main__":
    main()
