import json
for s in ("s5e8825", "s5e9925", "s5e9945"):
    d = json.load(open(f"{s}.json"))
    print(f"=== {s} ===")
    print("keys:", list(d.keys()))
    print("loader:", json.dumps(d.get("loader"), indent=1))
    print("signing:", json.dumps(d.get("signing"), indent=1))
