#!/usr/bin/env python3
"""Scan page-aligned starts over the whole file for each known footer end."""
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
        for item in tar.getmembers():
            if item.name == "sboot.bin.lz4":
                return lz4.frame.decompress(tar.extractfile(item).read())
    raise SystemExit


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("bl")
    ap.add_argument("--end", type=lambda v: int(v, 0), required=True)
    ap.add_argument("--mode", choices=("tee", "ree"), required=True)
    ap.add_argument("--step", type=lambda v: int(v, 0), default=0x1000)
    ap.add_argument("--lo", type=lambda v: int(v, 0), default=0)
    a = ap.parse_args()

    images = None
    with tarfile.open(a.bl, "r:*") as tar:
        images = {}
        for item in tar.getmembers():
            if item.isfile() and item.name.endswith(".lz4"):
                images[item.name.removesuffix(".lz4")] = lz4.frame.decompress(
                    tar.extractfile(item).read())
    fld = images["fld.bin"]
    foot = u32(fld, 0) * 512 - ST1_FOOTER
    image_type = u32(fld, foot + 28)
    key = cs.pub_key(bytes(fld[(foot + 100 if a.mode == "tee" else foot + 624):
                               (foot + 624 if a.mode == "tee" else foot + 1148)]))
    sb = images["sboot.bin"]
    print(f"mode={a.mode} end={a.end:#x} image_type={image_type} step={a.step:#x}", flush=True)
    hits = 0
    for start in range(a.lo, a.end - 0x300, a.step):
        for header in (False, True):
            try:
                cs.verify_st2(sb[start:a.end], key, a.mode, header, image_type)
            except Exception:
                continue
            print(f"  HIT start={start:#x} end={a.end:#x} header={header}", flush=True)
            hits += 1
    print(f"done hits={hits}", flush=True)


if __name__ == "__main__":
    main()
