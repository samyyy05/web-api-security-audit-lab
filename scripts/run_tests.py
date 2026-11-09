"""Reproducible, localhost-only vulnerability/remediation checks.

Examples:
 python scripts/run_tests.py --expect vulnerable --out evidence/automation/vulnerable.json
 python scripts/run_tests.py --expect fixed --out evidence/automation/fixed.json
"""
import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

import jwt
import requests

DEFAULT = "http://127.0.0.1:5000"
SECRET = "local-training-only-secret"  # ONLY the intentionally exposed training secret


def require_local_target(url):
    p = urlsplit(url)
    if p.scheme != "http" or p.hostname not in {"127.0.0.1", "localhost"} or p.port != 5000:
        raise SystemExit("Refusing to test: target must be the local lab at localhost:5000")


def record(name, observed, expected, explanation, results):
    item = {
        "test": name, "observed": observed, "expected": expected,
        "pass": observed == expected, "explanation": explanation,
    }
    results.append(item)
    print(("PASS" if item["pass"] else "FAIL") + f" | {name}: {observed} (expected {expected})")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default=DEFAULT)
    parser.add_argument("--expect", choices=["vulnerable", "fixed"], required=True)
    parser.add_argument("--out", default=None)
    args = parser.parse_args()
    require_local_target(args.base_url)
    base = args.base_url.rstrip("/")
    session = requests.Session()
    session.trust_env = False  # Prevent environment proxies from routing lab traffic elsewhere
    health = session.get(base + "/api/health", timeout=8)
    health.raise_for_status()
    actual_mode = health.json()["lab_mode"]
    if actual_mode != args.expect:
        raise SystemExit(f"Wrong laboratory mode: {actual_mode}. You requested {args.expect}.")

    login = session.post(base + "/api/login", json={
        "username": "alice", "password": "AlicePass123!"
    }, timeout=8)
    login.raise_for_status()
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    results = []

    expected_vuln = args.expect == "vulnerable"
    own = session.get(base + "/api/profiles/1", headers=headers, timeout=8)
    record("Authorized own profile", own.status_code, 200, "Control test", results)

    idor = session.get(base + "/api/profiles/2", headers=headers, timeout=8)
    record("IDOR / BOLA (Alice -> Bob)", idor.status_code,
           200 if expected_vuln else 403, "Object-level authorization", results)

    bad_access = session.get(base + "/api/admin/stats", headers=headers, timeout=8)
    record("Broken function-level access control", bad_access.status_code,
           200 if expected_vuln else 403, "Alice cannot access admin statistics", results)

    sqli = session.get(base + "/api/products", params={"q": "%' OR 1=1 -- "}, timeout=8)
    sqli.raise_for_status()
    count = sqli.json()["count"]
    record("SQL injection result count", count,
           4 if expected_vuln else 0, "SQL concatenation vs bound parameter", results)

    forged = jwt.encode({"sub": "1", "role": "admin", "exp":
        datetime.now(timezone.utc) + timedelta(minutes=5)},
        key="", algorithm="none")
    forged_response = session.get(base + "/api/me", headers={
        "Authorization": f"Bearer {forged}"
    }, timeout=8)
    record("Unsigned JWT accepted", forged_response.status_code,
           200 if expected_vuln else 401, "Signature validation", results)

    expired = jwt.encode({"sub": "1", "role": "user", "exp":
        datetime.now(timezone.utc) - timedelta(minutes=5)},
        SECRET, algorithm="HS256")
    expired_response = session.get(base + "/api/me", headers={
        "Authorization": f"Bearer {expired}"
    }, timeout=8)
    record("Expired JWT accepted", expired_response.status_code,
           200 if expected_vuln else 401, "Token expiration validation", results)

    marker = "<script>document.body.dataset.auditxss='confirmed'</script>"
    posted = session.post(base + "/api/comments", headers=headers,
                          json={"body": marker}, timeout=8)
    record("Create stored test comment", posted.status_code, 201,
           "Add a harmless DOM marker to the lab", results)
    page = session.get(base + "/comments", timeout=8)
    rendered_raw = marker in page.text
    record("Stored XSS raw script present", rendered_raw, expected_vuln,
           "Browser executes only in vulnerable mode; verify manually", results)

    summary = {
        "mode": args.expect,
        "target": base,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "all_pass": all(i["pass"] for i in results),
        "results": results,
    }
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"Saved {target}")
    print(f"\n{sum(i['pass'] for i in results)}/{len(results)} expected checks matched")
    if not summary["all_pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
