#!/usr/bin/env python3
"""Test explicit sboot part hypotheses and print footer details."""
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

    ends = [0x16000, 0x16b000, 0x217000, 0x3e9aa8, 0x3ee450, 0x619000,
            0x699000, 0x899330]
    for end in ends:
        f = end - ST2_FOOTER
        print(f"\nfooter end={end:#010x} foot={f:#x} rb={u32(sb,f)} "
              f"type={u32(sb,f+4)} kind={u32(sb,f+8)} "
              f"crc={u32(sb,f+12):08x} "
              f"sig0={sb[end-0x200:end-0x200+20].hex()}")
        # check for signer info in the 0x300 bytes before the footer
        for probe in range(f - 0x200, f, 4):
            if bytes(sb[probe:probe + 11]) == b"SignerVer03":
                print(f"   info marker at {probe:#x}")

    starts = [0x0, 0x16000, 0x96000, 0x16b000, 0x215000, 0x217000,
              0x219000, 0x3e9aa8, 0x3e9ab0, 0x3ee450, 0x3ef000, 0x619000,
              0x699000]
    print("\n=== hypothesis matrix ===")
    for end in ends:
        for start in starts:
            if start >= end - 0x300:
                continue
            for mode in ("ree", "tee"):
                for header in (False, True):
                    try:
                        rec = cs.verify_st2(sb[start:end], keys[mode], mode,
                                            header, image_type)
                    except Exception:
                        continue
                    print(f"  HIT [{start:#x}..{end:#x}] {mode} header={header} "
                          f"rb={rec['rollback']} idx={rec['key_index']}",
                          flush=True)

    for start, size, label in [
            (0x16000, 0x80, "after epbl"),
            (0x96000, 0x40, "bl2 candidate"),
            (0x16b000, 0x80, "after bl2"),
            (0x215000, 0x40, "dpm candidate"),
            (0x217000, 0x40, "dpm end"),
            (0x219000, 0x40, "lk candidate"),
            (0x3e9aa8, 0x80, "around lk footer"),
            (0x3ee450, 0x40, "after spkg"),
            (0x3ef000, 0x40, "after spkg pad"),
            (0x619000, 0x80, "el3 candidate"),
            (0x699000, 0x40, "after el3")]:
        dump(sb, start, size, label)


if __name__ == "__main__":
    main()
