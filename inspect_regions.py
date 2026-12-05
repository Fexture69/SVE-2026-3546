#!/usr/bin/env python3
"""Inspect region starts + AVB footer + embedded SignerVer03 in sboot.bin."""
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


def dump(data, start, size, label):
    print(f"\n--- {label}: {start:#x}..{start+size:#x} ---")
    for off in range(start, min(len(data), start + size), 16):
        row = data[off:off + 16]
        txt = "".join(chr(c) if 32 <= c < 127 else "." for c in row)
        print(f"  {off:08x}  {row.hex(' '):<47}  {txt}")


def signer(data, off):
    if bytes(data[off:off + 11]) != b"SignerVer03":
        return None
    def t(s, n):
        return bytes(data[off+s:off+s+n]).split(b"\0", 1)[0].decode("ascii", "replace")
    return {"firmware": t(0x20, 0x20), "product": t(0x50, 0x20),
            "keyset": t(0x70, 0x20), "image": t(0x9C, 0x64)}


def main():
    path = Path(sys.argv[1])
    sb = load_members(path)["sboot.bin"]

    avb = sb.find(b"AVBf")
    print(f"AVBf at {avb:#x}")
    if avb >= 0:
        ver_maj, ver_min = struct.unpack_from(">II", sb, avb + 4)
        orig = struct.unpack_from(">Q", sb, avb + 12)[0]
        vb_off = struct.unpack_from(">Q", sb, avb + 20)[0]
        vb_size = struct.unpack_from(">Q", sb, avb + 28)[0]
        print(f"  version={ver_maj}.{ver_min} original_size={orig:#x} "
              f"vbmeta_off={vb_off:#x} vbmeta_size={vb_size:#x}")
        print(f"  footer_end={avb + 0x40:#x} image_start={(avb + 0x40) - orig:#x}")

    sv = sb.find(b"SignerVer03", 0x10)
    print(f"embedded SignerVer03 at {sv:#x}: {signer(sb, sv)}")
    # try to interpret the 0x20 bytes before it
    dump(sb, sv - 0x40, 0x140, "before SignerVer03")

    for start in (0x16000, 0x16b000, 0x217000, 0x3e9aa8, 0x3ea000, 0x3ee450,
                  0x3ef000, 0x619000, 0x699000):
        dump(sb, start, 0x100, f"start {start:#x}")

    # look for a size field / header magic at each start
    print("\nfirst words at region starts:")
    for start in (0x0, 0x16000, 0x16b000, 0x217000, 0x3e9aa8, 0x3ea000,
                  0x3ee450, 0x3ef000, 0x619000, 0x699000):
        words = struct.unpack_from("<8I", sb, start)
        print(f"  {start:#010x}: " + " ".join(f"{w:08x}" for w in words))


if __name__ == "__main__":
    main()
