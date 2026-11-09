"""Local endpoint inventory - no brute force or intrusive scanning."""
import json
from pathlib import Path
from urllib.parse import urlsplit

import requests

base = "http://127.0.0.1:5000"
p = urlsplit(base)
if p.hostname != "127.0.0.1" or p.port != 5000:
    raise SystemExit("localhost lab only")
s = requests.Session()
s.trust_env = False
routes = ["/", "/api", "/api/health", "/api/products?q=Laptop", "/api/comments", "/comments"]
results = []
for path in routes:
    r = s.get(base + path, timeout=8)
    item = {"method": "GET", "path": path, "status": r.status_code,
            "content_type": r.headers.get("Content-Type", ""),
            "server": r.headers.get("Server", "")}
    results.append(item)
    print(item)
out = Path("evidence/recon/api-inventory.json")
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(results, indent=2), encoding="utf-8")
print("Wrote", out)
