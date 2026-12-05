#!/usr/bin/env python3
"""Derive s5e9945 sboot.bin part boundaries from the stock BL tar.

Reads the tar directly, decompresses members, finds the CodeSigner type from
fld.bin, then scans every image for ST2 footers (validated against the stock
tee/ree key indexes) to recover the sub-part boundaries.
"""
import struct
import sys
import tarfile
import zlib
from pathlib import Path

import lz4.frame

ST1_FOOTER = 2360
ST2_FOOTER = 0x210
ST2_SKIP = 0x200


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64be(buf, off):
    return struct.unpack_from(">Q", buf, off)[0]


def boundary(buf):
    if len(buf) >= 0x40 and buf[-0x40:-0x3C] == b"AVBf":
        val = u64be(buf, len(buf) - 0x34)
        assert 0 < val <= len(buf), f"bad AVB boundary {val:#x}"
        return val
    return len(buf)


def signer_info_at(buf, off):
    """Read a SignerVer03 block that starts at off, if present."""
    if bytes(buf[off:off + 11]) != b"SignerVer03":
        return None
    def text(start, size):
        raw = bytes(buf[off + start:off + start + size]).split(b"\0", 1)[0]
        return raw.decode("ascii", "replace")
    return {
        "firmware": text(0x20, 0x20),
        "product": text(0x50, 0x20),
        "keyset": text(0x70, 0x20),
        "image": text(0x9C, 0x64),
    }


def load_members(path):
    out = {}
    with tarfile.open(path, "r:*") as tar:
        for item in tar.getmembers():
            if not item.isfile() or not item.name.endswith(".lz4"):
                continue
            src = tar.extractfile(item)
            out[item.name.removesuffix(".lz4")] = lz4.frame.decompress(src.read())
    return out


def st2_footers(data, image_type, tee_crc, ree_crc, header=False):
    """Return list of (footer_off, end_off, kind) for valid ST2 footers."""
    hits = []
    for foot in range(0, len(data) - ST2_FOOTER + 1, 4):
        if u32(data, foot + 4) != image_type:
            continue
        kind = u32(data, foot + 8)
        if kind not in (0, 1):
            continue
        key_crc = tee_crc if kind == 0 else ree_crc
        if u32(data, foot + 12) not in (key_crc,):
            continue
        end = foot + ST2_FOOTER
        sig = data[end - ST2_SKIP:end - ST2_SKIP + 136]
        if len(sig) != 136 or any(sig[:20]) or any(sig[68:88]):
            continue
        hits.append((foot, end, kind))
    return hits


def main():
    path = Path(sys.argv[1])
    soc = sys.argv[2] if len(sys.argv) > 2 else "s5e9945"
    images = load_members(path)
    print("members:", " ".join(sorted(images)))

    fld = images["fld.bin"]
    size = u32(fld, 0) * 512
    print(f"fld.bin size field={size:#x} actual={len(fld):#x}")
    foot = size - ST1_FOOTER
    print(f"fld st1 footer @ {foot:#x}: ver={u32(fld, foot + 8)} "
          f"type={u32(fld, foot + 28)} rb={u32(fld, foot + 24)}")
    image_type = u32(fld, foot + 28)
    tee_blob = bytes(fld[foot + 100:foot + 624])
    ree_blob = bytes(fld[foot + 624:foot + 1148])
    st1_blob = bytes(fld[foot + 1288:foot + 1812])
    tee_crc = zlib.crc32(tee_blob)
    ree_crc = zlib.crc32(ree_blob)
    print(f"image_type={image_type} tee_crc={tee_crc:08x} ree_crc={ree_crc:08x}")
    for label, blob in (("tee", tee_blob), ("ree", ree_blob), ("st1", st1_blob)):
        x = int.from_bytes(blob[20:68], "big")
        y = int.from_bytes(blob[88:136], "big")
        print(f"  {label} pub x={x:096x}")
        print(f"  {label} pub y={y:096x}")

    for name in sorted(images):
        data = images[name]
        end = boundary(data)
        info = signer_info_at(data, end - ST2_FOOTER - 0x100)
        print(f"\n=== {name} len={len(data):#x} boundary={end:#x} "
              f"avb={'yes' if end != len(data) else 'no'} info={info}")
        if name == "sboot.bin":
            hits = st2_footers(data, image_type, tee_crc, ree_crc)
            print(f"  st2 footers: {len(hits)}")
            for f, e, k in hits:
                print(f"   end={e:#010x} (size={e:#x}) key={'tee' if k == 0 else 'ree'}"
                      f" info={signer_info_at(data, f - 0x100)}")

    # Identify sboot parts by scanning each candidate slice for strings.
    sb = images["sboot.bin"]
    hits = st2_footers(sb, image_type, tee_crc, ree_crc)
    markers = {
        "LK": [b"parallel_download_init", b"compressed_download_init", b"blk_bread",
               b"S-LK", b"s-lk", b"exynos"],
        "BL2": [b"BL2", b"bl2", b"EL3", b"epbl", b"EPBL", b"DPM", b"dpm"],
        "monitor": [b"el3_mon", b"EL3_MON", b"monitor"],
    }
    starts = [0] + [e for _, e, _ in hits]
    bounds = sorted(set(starts))
    print("\n=== candidate sboot slice map ===")
    prev = 0
    for e in bounds:
        if e <= prev:
            continue
        chunk = sb[prev:e]
        found = [label for label, pats in markers.items()
                 if any(p in chunk for p in pats)]
        # also look for the SignerVer03 image name that precedes a footer
        info = signer_info_at(sb, e - 0x100 - ST2_FOOTER) if e >= 0x310 else None
        print(f"  [{prev:#010x} .. {e:#010x}) size={e - prev:#x} markers={found}")
        prev = e
    if prev < len(sb):
        print(f"  [{prev:#010x} .. {len(sb):#010x}) size={len(sb) - prev:#x} (tail)")


if __name__ == "__main__":
    main()
