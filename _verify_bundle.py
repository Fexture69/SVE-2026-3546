#!/usr/bin/env python3
"""Decode every bundle entry with the loader's own lzma_dec and verify hashes."""
import hashlib
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import signer  # noqa: E402

BL = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else HERE / "BL_s5e9945_CUSTOM.tar.md5"
BUNDLE = HERE / "loader" / "bundle.bin"
HOST = Path("/tmp/lzma_host")

subprocess.run(["cc", "-O2", "-Iloader", "loader/lzma_host.c",
                "loader/lzma_dec.c", "-o", str(HOST)], check=True, cwd=HERE)

layout, imgs = signer.load_stock(BL, "s5e9945")
data = BUNDLE.read_bytes()
magic, ver, hdr, total, count, ent_size, data_off, pit_i, dict_size, digest = \
    struct.unpack_from("<IHH6I32s", data)
assert magic == 0x42333541 and ver == 1 and hdr == 64
assert total == len(data) and ent_size == 128
assert hashlib.sha256(data[64:]).digest() == digest
print(f"header ok: {count} entries, pit_index={pit_i}, dict={dict_size:#x}")

ok = True
for index in range(count):
    off = hdr + index * ent_size
    name, eoff, packed, raw, flags, ehash, _ = struct.unpack_from(
        "<32sIIII32s48s", data, off)
    name = name.split(b"\0", 1)[0].decode()
    blob = data[eoff:eoff + packed]
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(blob)
        src = f.name
    out = src + ".out"
    r = subprocess.run([str(HOST), src, str(raw), out])
    got = Path(out).read_bytes()
    good = (r.returncode == 0 and len(got) == raw and
            hashlib.sha256(got).digest() == ehash)
    if name in imgs:
        good = good and got == imgs[name]
    print(f"  {name:14s} raw={raw:#9x} packed={packed:#8x} "
          f"flags={flags} {'OK' if good else 'FAIL'}")
    ok &= good
    Path(src).unlink()
    Path(out).unlink()

print("ALL OK" if ok else "FAILURES")
sys.exit(0 if ok else 1)
