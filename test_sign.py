#!/usr/bin/env python3
"""Sign the stock s5e9945 BL with the attacker keys (no LK patch)."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import cs  # noqa: E402
import signer  # noqa: E402

bl = Path(sys.argv[1])
layout, stock = signer.load_stock(bl, "s5e9945")
keys = cs.Keys.load(HERE / "signer" / "keys")
images, info = signer.sign_images(stock, layout, keys)
print("sign_images ok:", info.get("ok"))
out = HERE / "images_signed"
out.mkdir(exist_ok=True)
for name, data in images.items():
    (out / name).write_bytes(data)
print("wrote", out)
