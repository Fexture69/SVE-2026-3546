#!/usr/bin/env python3
"""Identify the two SPKG blobs and the 0x16000..0x96000 region."""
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


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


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
    ap_args = sys.argv[1:]
    images = load(Path(ap_args[0]))
    fld = images["fld.bin"]
    foot = u32(fld, 0) * 512 - ST1_FOOTER
    image_type = u32(fld, foot + 28)
    keys = {
        "tee": cs.pub_key(bytes(fld[foot + 100:foot + 624])),
        "ree": cs.pub_key(bytes(fld[foot + 624:foot + 1148])),
    }
    sb = images["sboot.bin"]

    for at in (0x3e3210, 0x3e9ab0):
        print(f"SPKG at {at:#x}: magic={sb[at:at+4]!r} "
              f"size={u32(sb,at+4):#x} ver={u32(sb,at+8):#x} "
              f"hdr={u32(sb,at+12):#x} elf={sb[at+0x11:at+0x15]!r}")

    for start, end in [(0x3e3210, 0x3e9aa8), (0x3e3221, 0x3e9aa8),
                       (0x3e3221, 0x3e9aa8), (0x3e3210, 0x3ee450)]:
        for header in (False, True):
            try:
                rec = cs.verify_st2(sb[start:end], keys["ree"], "ree", header,
                                    image_type)
            except Exception as exc:
                print(f"  [{start:#x}..{end:#x}] header={header}: {exc}")
                continue
            print(f"  OK [{start:#x}..{end:#x}] header={header} rb={rec['rollback']}")

    dump(sb, 0x3e3200, 0x40, "SPKG1")
    dump(sb, 0x16000, 0x60, "region X head")
    dump(sb, 0x95f80, 0x80, "region X tail / bl2 head")

    print("\nmagic scan in X [0x16000..0x96000]:")
    window = sb[0x16000:0x96000]
    for name, magic in [
            ("FDT", b"\xd0\x0d\xfe\xed"), ("ELF", b"\x7fELF"),
            ("SPKG", b"SPKG"), ("LZ4", b"\x04\x22\x4d\x18"),
            ("gzip", b"\x1f\x8b"), ("AVBf", b"AVBf"),
            ("SignerVer03", b"SignerVer03"), ("SDBL", b"SDBL"),
            ("BOOT", b"BOOT"), ("SSP", b"SSP")]:
        offs = []
        at = window.find(magic)
        while at >= 0:
            offs.append(0x16000 + at)
            at = window.find(magic, at + 1)
        print(f"  {name}: {[hex(o) for o in offs[:10]]}")

    # tail of X
    last = max(i for i, b in enumerate(window) if b)
    print(f"last nonzero in X at {0x16000 + last:#x}")
    dump(sb, 0x16000 + last - 0x30, 0x60, "X last bytes")
    dump(sb, 0x95f80, 0x90, "X tail padding")
    # verify no ST2 footer immediately before 0x96000
    for end in (0x96000, 0x96100, 0xA0000):
        f = end - 0x210
        print(f"  candidate footer end={end:#x}: rb={u32(sb,f)} type={u32(sb,f+4)} "
              f"kind={u32(sb,f+8)} crc={u32(sb,f+12):08x}")


if __name__ == "__main__":
    main()
