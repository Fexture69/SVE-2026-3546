import sys
from pathlib import Path
sys.path.insert(0, "signer")
import cs, signer

B = Path("BL_S926BXXUIEZJB_S926BXXUIEZJB_MQB116285047_REV00_user_low_ship_MULTI_CERT.tar.md5")
R = B / (B.name[:-8] + "_RESIGNED.tar.md5")
layout, imgs = signer.load_stock(R, "s5e9945")
keys = cs.Keys.load(Path("signer/keys"))
info = signer.check(imgs, layout, keys)
print("check OK:", {k: info[k] for k in list(info)[:6]} if isinstance(info, dict) else info)
