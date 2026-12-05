#!/usr/bin/env python3
"""Inventory ST1/ST2 structure of every BL member."""
import struct
import sys
import tarfile
import zlib
from pathlib import Path

import lz4.frame

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import cs  # noqa: E402
import avb  # noqa: E402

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


def main():
    images = load(Path(sys.argv[1]))
    fld = images["fld.bin"]
    foot = u32(fld, 0) * 512 - ST1_FOOTER
    image_type = u32(fld, foot + 28)
    tee_blob = bytes(fld[foot + 100:foot + 624])
    ree_blob = bytes(fld[foot + 624:foot + 1148])
    tee_crc = zlib.crc32(tee_blob)
    ree_crc = zlib.crc32(ree_blob)
    keys = {"tee": cs.pub_key(tee_blob), "ree": cs.pub_key(ree_blob)}
    print(f"image_type={image_type} tee_crc={tee_crc:08x} "
          f"ree_crc={ree_crc:08x}")

    for name in sorted(images):
        data = images[name]
        print(f"\n=== {name} len={len(data):#x} first={u32(data,0):#x} "
              f"avb={avb.footer(data) is not None}")
        # ST1?
        size = u32(data, 0) * 512
        if 0 < size <= len(data):
            try:
                rec = cs.verify_st1(data[:size], None, image_type)
                print(f"  ST1 [0..{size:#x}] ok rb={rec['rollback']}")
            except Exception as exc:
                print(f"  ST1 [0..{size:#x}] {exc}")
        # whole-image ST2?
        for mode in ("ree", "tee"):
            for header in (False, True):
                try:
                    rec = cs.verify_st2(data, keys[mode], mode, header,
                                        image_type)
                except Exception:
                    continue
                print(f"  ST2 whole {mode} header={header} "
                      f"rb={rec['rollback']} idx={rec['key_index']}")
        # AVB?
        if avb.footer(data) is not None:
            try:
                avb.verify_wrap(data, None, name.removesuffix(".img")
                                .removesuffix(".bin"))
                print("  AVB wrap ok")
            except Exception as exc:
                print(f"  AVB wrap: {exc}")
        # footer scan
        hits = []
        for f in range(0, len(data) - ST2_FOOTER + 1, 4):
            if u32(data, f + 4) != image_type:
                continue
            kind = u32(data, f + 8)
            if kind not in (0, 1):
                continue
            crc = u32(data, f + 12)
            if crc not in (tee_crc, ree_crc):
                continue
            end = f + ST2_FOOTER
            sig = data[end - 0x200:end - 0x200 + 136]
            if len(sig) != 136 or any(sig[:20]) or any(sig[68:88]):
                continue
            hits.append((end, kind, crc))
        for end, kind, crc in hits:
            mode = "tee" if kind == 0 else "ree"
            info_at = end - 0x310
            has_info = (0 <= info_at and
                        bytes(data[info_at:info_at + 11]) == b"SignerVer03")
            print(f"  footer end={end:#010x} {mode} "
                  f"crc={crc:08x} info={has_info}")
        # try contiguous partition: starts at 0 and at each previous end
        if hits:
            starts = [0] + [e for e, _, _ in hits]
            print("  candidate parts:")
            for i, (end, kind, crc) in enumerate(hits):
                mode = "tee" if kind == 0 else "ree"
                cands = sorted({0, *(e for e, _, _ in hits if e < end)})
                ok = None
                for s in cands:
                    if s >= end - 0x300:
                        continue
                    try:
                        cs.verify_st2(data[s:end], keys[mode], mode, False,
                                      image_type)
                    except Exception:
                        continue
                    ok = s
                    break
                print(f"    end={end:#x} {mode} contiguous_start={ok} "
                      f"info={has_info if False else ''}")


if __name__ == "__main__":
    main()
