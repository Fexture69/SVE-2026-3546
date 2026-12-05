#!/usr/bin/env python3
"""Dump sboot.bin structural landmarks: headers, SignerVer03 blocks, footer regions."""
import struct
import sys
import tarfile
from pathlib import Path

import lz4.frame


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


def find_all(data, pat):
    out, at = [], data.find(pat)
    while at >= 0:
        out.append(at)
        at = data.find(pat, at + 1)
    return out


def dump(data, start, size, label):
    print(f"\n--- {label}: {start:#x}..{start+size:#x} ---")
    for off in range(start, min(len(data), start + size), 16):
        row = data[off:off + 16]
        txt = "".join(chr(c) if 32 <= c < 127 else "." for c in row)
        print(f"  {off:08x}  {row.hex(' '):<47}  {txt}")


def main():
    path = Path(sys.argv[1])
    sb = load_members(path)["sboot.bin"]
    print(f"len={len(sb):#x}")
    for pat in (b"SignerVer03", b"EPBL", b"BL2", b"SB1", b"SB2", b"SB3", b"SLSI",
                b"AVBf", b"ANDROID", b"BOOTLDR", b"secure", b"el3_mon"):
        offs = find_all(sb, pat)
        print(f"{pat!r}: {len(offs)} -> {[hex(o) for o in offs[:20]]}")

    dump(sb, 0, 0x600, "start of sboot")
    for end in (0x16000, 0x16b000, 0x217000, 0x3e9aa8, 0x3ee450, 0x619000, 0x699000):
        dump(sb, end - 0x400, 0x400, f"pre-footer end={end:#x}")
    dump(sb, len(sb) - 0x400, 0x400, "tail")


if __name__ == "__main__":
    main()
