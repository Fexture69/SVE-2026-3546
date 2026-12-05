#!/usr/bin/env python3
"""Dump the s5e9945 keystorage key table."""
import struct
import sys
import tarfile
from pathlib import Path

import lz4.frame

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import cs  # noqa: E402


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def load(path):
    with tarfile.open(path, "r:*") as tar:
        for item in tar.getmembers():
            if item.name == "keystorage.bin.lz4":
                return lz4.frame.decompress(tar.extractfile(item).read())
    raise SystemExit


def main():
    ks = load(Path(sys.argv[1]))[:0x4000]
    version, header, count, record, meta, name_len, meta_len, slots = \
        cs._key_table(ks)
    print(f"version={version:#x} header={header:#x} count={count} "
          f"record={record} meta={meta:#x} name_len={name_len} "
          f"meta_len={meta_len} slots={slots}")
    names, indexes = set(), set()
    for slot in range(slots):
        item = meta + slot * meta_len
        raw_name = bytes(ks[item:item + name_len])
        name = raw_name.split(b"\0", 1)[0]
        index = u32(ks, item + name_len)
        kind = u32(ks, item + name_len + 4)
        body = header + slot * record
        crc = u32(ks, body) if body + 4 <= len(ks) else None
        mark = ""
        if name in names:
            mark += " DUPNAME"
        if index and index in indexes:
            mark += " DUPIDX"
        if name:
            names.add(name)
        if index:
            indexes.add(index)
        print(f"  slot {slot:2d}: name={name!r} index={index:08x} "
              f"kind={kind:#x} body_crc={crc:08x}{mark}")
        if slot >= count:
            break
    print(f"attacker ree crc="
          f"{__import__('zlib').crc32(cs.pub_blob(cs.Keys.load(HERE / 'signer' / 'keys').ree)):08x}")
    print(f"attacker avb crc="
          f"{__import__('zlib').crc32((HERE / 'signer' / 'keys' / 'avb.pubkey').read_bytes()):08x}")


if __name__ == "__main__":
    main()
