"""Search files (raw bytes, and .gz contents) for a secret in its common encodings. Prints only counts and paths, never the value."""

import base64
import gzip
import json
import os
import sys
import urllib.parse

value = open(sys.argv[1]).read().strip()
v = value.encode()
forms = {
    "raw": v,
    "b64": base64.b64encode(v).rstrip(b"="),
    "b64url": base64.urlsafe_b64encode(v).rstrip(b"="),
    "hex": v.hex().encode(),
    "HEX": v.hex().upper().encode(),
    "urlquote": urllib.parse.quote(value, safe="").encode(),
    "json": json.dumps(value)[1:-1].encode(),
    "bearer-b64": base64.b64encode(b"Bearer " + v).rstrip(b"="),
    "utf16le": value.encode("utf-16-le"),
    "half1": v[: len(v) // 2],
    "half2": v[len(v) // 2 :],
}
files = hits = 0
for root in sys.argv[2:]:
    paths = [root] if os.path.isfile(root) else [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]
    for p in paths:
        try:
            data = open(p, "rb").read()
        except OSError:
            continue
        if p.endswith(".gz"):
            try:
                data = gzip.decompress(data)
            except Exception:
                pass
        files += 1
        for name, f in forms.items():
            if f in data:
                hits += 1
                print(f"HIT {name}: {p}")
print(f"scanned {files} files, {hits} hits")
