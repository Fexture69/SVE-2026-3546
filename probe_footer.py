#!/usr/bin/env python3
"""Probe the unexplained 0x3e9aa8 footer and check AVB boundary effects."""
import struct
import sys
import tarfile
from pathlib import Path

import lz4.frame

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import cs  # noqa: E402

ST1_FOOTER = 2360
ST2_FOOTER = 0x210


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


def dump(data, start, size, label):
    print(f"\n--- {label} {start:#x}..{start+size:#x} ---")
    for off in range(start, min(len(data), start + size), 16):
        row = data[off:off + 16]
        txt = "".join(chr(c) if 32 <= c < 127 else "." for c in row)
        print(f"  {off:08x}  {row.hex(' '):<47}  {txt}")


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("bl")
    a = ap.parse_args()
    images = load(a.bl)
    fld = images["fld.bin"]
    foot = u32(fld, 0) * 512 - ST1_FOOTER
    image_type = u32(fld, foot + 28)
    keys = {
        "tee": cs.pub_key(bytes(fld[foot + 100:foot + 624])),
        "ree": cs.pub_key(bytes(fld[foot + 624:foot + 1148])),
    }
    sb = images["sboot.bin"]
    end = 0x3e9aa8

    for base, n in ((0x3e9a40, 0x80), (0x618fc0, 0x60), (0x3ee430, 0x40),
                    (0x16afe0, 0x40), (0x698fe0, 0x40)):
        dump(sb, base, n, f"around {base:#x}")

    # Does boundary() trip on the embedded AVBf for any candidate chunk?
    for start in (0x0, 0x219000, 0x217000, 0x3e9ab0, 0x3ef000, 0x619000,
                  0x699000):
        chunk = sb[start:end]
        print(f"boundary([{start:#x}..{end:#x}]) = {cs.boundary(chunk):#x} "
              f"(len {len(chunk):#x})")

    print("\nscan starts for end 0x3e9aa8 (window around 0x219000)")
    hits = 0
    for start in range(0x218000, 0x21a000, 4):
        for header in (False, True):
            try:
                cs.verify_st2(sb[start:end], keys["ree"], "ree", header,
                              image_type)
            except Exception:
                continue
            print(f"  HIT start={start:#x} header={header}", flush=True)
            hits += 1
    print(f"window hits={hits}")

    print("\nscan starts for end 0x3e9aa8 (near the footer itself)")
    for start in range(0x3e8800, end - 0x300, 4):
        for header in (False, True):
            try:
                cs.verify_st2(sb[start:end], keys["ree"], "ree", header,
                              image_type)
            except Exception:
                continue
            print(f"  HIT start={start:#x} header={header}", flush=True)

    # Try alternative image types for the obvious range
    for it in range(0, 8):
        for header in (False, True):
            try:
                cs.verify_st2(sb[0x219000:end], keys["ree"], "ree", header, it)
            except Exception:
                continue
            print(f"  HIT type={it} start=0x219000 header={header}", flush=True)


if __name__ == "__main__":
    main()
