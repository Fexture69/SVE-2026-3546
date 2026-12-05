#!/usr/bin/env python3
"""Characterise sboot.bin regions: strings, magics, code density."""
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
    raise SystemExit("no sboot")


REGIONS = [
    ("epbl", 0x0, 0x16000),
    ("r2", 0x16000, 0x16b000),
    ("r3", 0x16b000, 0x217000),
    ("r4", 0x217000, 0x3e9aa8),
    ("spkg", 0x3e9ab0, 0x3ee450),
    ("r6", 0x3ee450, 0x619000),
    ("r7", 0x619000, 0x699000),
    ("tail", 0x699000, 0x899330),
]

PRINT = [b"Welcome", b"Linux version", b"S-LK", b"lk", b"EL3", b"EL3_MON",
         b"secure", b"TEE", b"trustzone", b"DTB", b"dtb", b"ODIN", b"Odin",
         b"USB", b"download", b"decompress", b"lz4", b"LZ4", b"gzip",
         b"epbl", b"EPBL", b"bl2", b"BL2", b"pbl", b"PBL", b"dpm", b"DPM",
         b"ssp", b"SSP", b"selftest", b"Verification", b"Samsung"]


def strings(data, start, end, minimum=6, limit=40):
    pat = re.compile(rb"[\x20-\x7e]{%d,}" % minimum)
    out = []
    for m in pat.finditer(data, start, end):
        out.append((m.start(), m.group()[:90].decode("ascii", "replace")))
        if len(out) >= limit:
            break
    return out


def main():
    sb = load(Path(sys.argv[1]))
    for pat in (b"SPKG", b"ELF", b"daeh", b"head", b"AVBf",
                b"SignerVer03", b"EVT0", b"SM-S926", b"S926B"):
        offs, at = [], sb.find(pat)
        while at >= 0:
            offs.append(at)
            at = sb.find(pat, at + 1)
        print(f"{pat!r}: {[hex(o) for o in offs[:20]]}")

    for name, start, end in REGIONS:
        d = sb[start:end]
        zeros = d.count(0)
        print(f"\n=== {name} {start:#x}..{end:#x} size={end-start:#x} "
              f"zeros={zeros/(len(d) or 1):.1%} first={u32(sb,start):#x}")
        hits = []
        for p in PRINT:
            at = d.find(p)
            if at >= 0:
                hits.append((p.decode(), hex(start + at)))
        print(f"  markers: {hits[:20]}")
        for off, text in strings(sb, start, min(end, start + 0x200000), 8, 12):
            print(f"   {off:#x}  {text}")


if __name__ == "__main__":
    main()
