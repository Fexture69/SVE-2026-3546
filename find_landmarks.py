#!/usr/bin/env python3
"""Find candidate image starts/landmarks inside sboot.bin."""
import re
import struct
import sys
import tarfile
from pathlib import Path

import lz4.frame


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def load(path):
    with tarfile.open(path, "r:*") as tar:
        for item in tar.getmembers():
            if item.name == "sboot.bin.lz4":
                return lz4.frame.decompress(tar.extractfile(item).read())
    raise SystemExit


def dump(data, start, size, label):
    print(f"\n--- {label} {start:#x}..{start+size:#x} ---")
    for off in range(start, min(len(data), start + size), 16):
        row = data[off:off + 16]
        txt = "".join(chr(c) if 32 <= c < 127 else "." for c in row)
        print(f"  {off:08x}  {row.hex(' '):<47}  {txt}")


def main():
    sb = load(Path(sys.argv[1]))

    # 1. What is around 0x96000 (BL2 start) and 0x95df0 (possible footer)?
    dump(sb, 0x95d80, 0x120, "around 0x95df0")
    dump(sb, 0x96000, 0x120, "BL2 start 0x96000")

    # 2. first nonzero in the LK window
    lo, hi = 0x217000, 0x3e9aa8
    first = next((i for i in range(lo, hi) if sb[i]), None)
    print(f"\nfirst nonzero after {lo:#x}: {first:#x}" if first else "\nall zero")
    if first is not None:
        dump(sb, max(lo, first - 0x40), 0x180, "first data in LK window")

    # 3. candidate header offsets in the LK window
    print("\npage-aligned offsets with small first word (LK window):")
    cands = []
    for off in range(lo, hi - 0x20, 0x1000):
        first_word = u32(sb, off)
        if 0x10 <= first_word <= 0x200000:
            cands.append(off)
    print(" ", [hex(c) for c in cands])

    # 4. look for ELF / SPKG / LK / built strings in the LK window
    for pat in (b"ELF", b"SPKG", b"S-LK", b"Welcome", b"Built :",
                b"s5e9945", b"v2.8", b"release)", b"PT105682",
                b"el3_mon", b"BL2", b"dpm"):
        offs, at = [], sb.find(pat, lo)
        while 0 <= at < hi:
            offs.append(at)
            at = sb.find(pat, at + 1)
        print(f"  {pat!r}: {[hex(o) for o in offs[:12]]}")

    # 5. inspect likely candidate start regions
    for off in cands[:8]:
        dump(sb, off, 0x60, f"cand {off:#x}")

    # 6. region [0x3ee450..0x619000] landmarks
    lo2, hi2 = 0x3ee450, 0x619000
    first2 = next((i for i in range(lo2, hi2) if sb[i]), None)
    print(f"\nfirst nonzero after {lo2:#x}: {first2:#x}")
    for off in range(lo2, hi2 - 0x20, 0x1000):
        fw = u32(sb, off)
        if 0x10 <= fw <= 0x400000:
            print(f"  candidate {off:#x} first={fw:#x}")
    for pat in (b"ELF", b"SPKG", b"Built :", b"s5e9945", b"release)",
                b"v2.", b"USB", b"secure"):
        offs, at = [], sb.find(pat, lo2)
        while 0 <= at < hi2:
            offs.append(at)
            at = sb.find(pat, at + 1)
        print(f"  {pat!r}: {[hex(o) for o in offs[:12]]}")


if __name__ == "__main__":
    main()
