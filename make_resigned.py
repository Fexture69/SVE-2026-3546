#!/usr/bin/env python3
"""Patch LK + sign the stock s5e9945 BL, producing a re-signed tar for resolve.py."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "signer"))
import cs  # noqa: E402
import signer  # noqa: E402
import patches  # noqa: E402
import sign_bl  # noqa: E402

bl = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve()
layout, stock = signer.load_stock(bl, "s5e9945")
keys = cs.Keys.load(HERE / "signer" / "keys")
stock, d2 = sign_bl.patch_lk(stock, layout)
images, info = signer.sign_images(stock, layout, keys)
patches.check_lk(layout.lk(images), d2)
signer.write_tar(images, layout, out, out.name.removesuffix(".md5"))
print("D2: absent" if d2 is None else f"D2: LK+{d2:#x}")
print(out)
