#!/usr/bin/env python3
"""Inventory a Samsung BL_*.tar.md5: list members, decompress, fingerprint."""
import hashlib
import re
import sys
import tarfile
from pathlib import Path

import lz4.frame

PATTERN_S5E = re.compile(rb"s5e[0-9]{4}\x00")
MARKERS = [
    b"parallel_download_init",
    b"compressed_download_init",
    b"blk_bread",
    b"blk_bwrite",
    b"em_crypto_sha256",
    b"check_otp_input",
    b"display_dmc_screen",
]


def main() -> None:
    path = Path(sys.argv[1])
    raw = path.read_bytes()
    body, _, md5_line = raw.rpartition(b"\n")
    if md5_line:
        expected = md5_line.split()[0].encode()
        actual = hashlib.md5(body).hexdigest().encode()
        print(f"md5 {'ok' if expected == actual else f'MISMATCH {expected.decode()} != {actual.decode()}'}")

    with tarfile.open(path, "r:*") as tar:
        members = [item for item in tar.getmembers() if item.isfile()]
        print(f"{len(members)} members")
        for item in members:
            src = tar.extractfile(item)
            data = src.read() if src else b""
            if item.name.endswith(".lz4"):
                data = lz4.frame.decompress(data)
                kind = "lz4"
            else:
                kind = "raw"
            digest = hashlib.sha256(data).hexdigest()[:16]
            hits = sorted({m.group().rstrip(b"\0").decode() for m in PATTERN_S5E.finditer(data)})
            markers = [name.decode() for name in MARKERS if name in data]
            print(
                f"{item.name:24} {kind:4} packed={item.size:#9x} size={len(data):#9x} "
                f"sha256={digest} soc={hits} markers={markers}"
            )


if __name__ == "__main__":
    main()