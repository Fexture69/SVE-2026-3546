#!/usr/bin/env python3
"""Locate exact ST2 chunk starts by scanning page-aligned offsets."""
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


def scan(sb, lo, hi, end, key, mode, image_type, header, label):
    found = []
    for start in range(lo, hi, 0x1000):
        if start + 0x300 >= end:
            break
        try:
            cs.verify_st2(sb[start:end], key, mode, header, image_type)
        except Exception:
            continue
        found.append(start)
        print(f"  {label} {mode} header={header}: start={start:#x}", flush=True)
    return found


def main():
    images = load(Path(sys.argv[1]))
    fld = images["fld.bin"]
    foot = u32(fld, 0) * 512 - ST1_FOOTER
    image_type = u32(fld, foot + 28)
    keys = {
        "tee": cs.pub_key(bytes(fld[foot + 100:foot + 624])),
        "ree": cs.pub_key(bytes(fld[foot + 624:foot + 1148])),
    }
    sb = images["sboot.bin"]

    jobs = [
        ("bl2", 0x16000, 0x16b000, "ree"),
        ("dpm", 0x16b000, 0x217000, "tee"),
        ("lk", 0x217000, 0x3e9aa8, "ree"),
    ]
    for label, lo, end, mode in jobs:
        print(f"\n== {label} [{lo:#x}..{end:#x}] mode={mode}", flush=True)
        for header in (False, True):
            scan(sb, lo, end - 0x1000, end, keys[mode], mode, image_type,
                 header, label)


if __name__ == "__main__":
    main()
