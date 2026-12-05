#!/usr/bin/env python3
"""Cryptographically verify sboot.bin part boundaries using the stock key blobs."""
import struct
import sys
import tarfile
import zlib
from pathlib import Path

import lz4.frame

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import cs  # noqa: E402

ST1_FOOTER = 2360
ST2_FOOTER = 0x210
ST2_SKIP = 0x200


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
    tee_blob = bytes(fld[foot + 100:foot + 624])
    ree_blob = bytes(fld[foot + 624:foot + 1148])
    keys = {"tee": cs.pub_key(tee_blob), "ree": cs.pub_key(ree_blob)}
    blobs = {"tee": tee_blob, "ree": ree_blob}
    print(f"image_type={image_type} tee_crc={zlib.crc32(tee_blob):08x} "
          f"ree_crc={zlib.crc32(ree_blob):08x}", flush=True)

    sb = images["sboot.bin"]
    print(f"sboot.bin len={len(sb):#x}", flush=True)

    # candidate ends: footer fields must match a known key index
    ends = []
    for f in range(0, len(sb) - ST2_FOOTER + 1, 4):
        if u32(sb, f + 4) != image_type:
            continue
        kind = u32(sb, f + 8)
        if kind not in (0, 1):
            continue
        if u32(sb, f + 12) != zlib.crc32(blobs["tee" if kind == 0 else "ree"]):
            continue
        end = f + ST2_FOOTER
        sig = sb[end - ST2_SKIP:end - ST2_SKIP + 136]
        if len(sig) != 136 or any(sig[:20]) or any(sig[68:88]):
            continue
        ends.append(end)
    ends = sorted(set(ends))
    print(f"candidate ends: {[hex(e) for e in ends]}", flush=True)

    starts = [0] + [e for e in ends if e < len(sb)]
    verified = []
    for end in ends:
        for start in starts:
            if start >= end:
                continue
            chunk = sb[start:end]
            for mode in ("tee", "ree"):
                for header in (False, True):
                    try:
                        rec = cs.verify_st2(chunk, keys[mode], mode, header, image_type)
                    except Exception:
                        continue
                    verified.append((start, end, mode, header, rec))
    print("\nverified ST2 signatures (start, end, mode, header):", flush=True)
    for start, end, mode, header, rec in verified:
        print(f"  {start:#010x}..{end:#010x}  size={end-start:#x}  {mode:3} "
              f"header={header} rb={rec['rollback']} idx={rec['key_index']}")

    print("\nwhole-image check:", flush=True)
    for mode in ("tee", "ree"):
        try:
            rec = cs.verify_st2(sb, keys[mode], mode, False, image_type)
            print(f"  whole sboot.bin verifies as {mode}: rb={rec['rollback']}")
        except Exception as exc:
            print(f"  whole sboot.bin {mode}: {exc}")

    # Which verified slices contain LK-specific strings?
    probes = {
        "lk": [b"parallel_download_init", b"compressed_download_init", b"blk_bread", b"S-LK"],
        "epbl": [b"EPBL", b"epbl"],
        "bl2": [b"BL2", b"bl2"],
        "dpm": [b"DPM", b"dpm"],
        "el3": [b"el3_mon", b"EL3_MON", b"monitor"],
    }
    print("\nmarker offsets:", flush=True)
    for name, pats in probes.items():
        hits = []
        for p in pats:
            at = sb.find(p)
            while at >= 0 and len(hits) < 12:
                hits.append((p.decode(), at))
                at = sb.find(p, at + 1)
        print(f"  {name}: {[(s, hex(o)) for s, o in hits[:12]]}")


if __name__ == "__main__":
    main()
