#!/usr/bin/env python3
"""Write the raw LK part of the stock or signed BL to a file."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "signer"))
import signer  # noqa: E402

bl = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve()
layout, stock = signer.load_stock(bl, "s5e9945")
out.write_bytes(layout.lk(stock))
print(f"{out} {out.stat().st_size:#x}")
