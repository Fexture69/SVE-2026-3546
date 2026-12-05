#!/usr/bin/env python3
"""Search the true start offset of an ST2-signed part ending at a known footer."""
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


def load_members(path):
    out = {}
    with tarfile.open(path, "r:*") as tar:
        for item in tar.getmembers():
            if item.isfile() and item.name.endswith(".lz4"):
                src = tar.extractfile(item)
                out[item.name.removesuffix(".lz4")] = lz4.frame.decompress(src.read())
    return out


def main():
    path = Path(sys.argv[1])
    images = load_members(path)
    fld = images["fld.bin"]
    foot = u32(fld, 0) * 512 - ST1_FOOTER
    image_type = u32(fld, foot + 28)
    keys = {
        "tee": cs.pub_key(bytes(fld[foot + 100:foot + 624])),
        "ree": cs.pub_key(bytes(fld[foot + 624:foot + 1148])),
    }
    sb = images["sboot.bin"]

    targets = [
        (0x16000, 0x16b000, "ree"),
        (0x16b000, 0x217000, "tee"),
        (0x217000, 0x3e9aa8, "ree"),
        (0x3e9aa8, 0x3ee450, "ree"),
        (0x3ee450, 0x619000, "ree"),
        (0x619000, 0x699000, "tee"),
    ]
    for prev_end, end, mode in targets:
        print(f"\npart ending {end:#x} mode={mode} (prev_end {prev_end:#x})", flush=True)
        found = []
        # test starts from a little before prev_end up to prev_end+0x400
        lo = max(0, prev_end - 0x40)
        hi = min(end - 0x200, prev_end + 0x800)
        for start in range(lo, hi, 4):
            chunk = sb[start:end]
            if len(chunk) <= 0x300:
                continue
            for header in (False, True):
                try:
                    cs.verify_st2(chunk, keys[mode], mode, header, image_type)
                except Exception:
                    continue
                found.append((start, header))
                print(f"  VERIFIED start={start:#x} header={header}", flush=True)
        if not found:
            print("  no start in window verifies", flush=True)


if __name__ == "__main__":
    main()
