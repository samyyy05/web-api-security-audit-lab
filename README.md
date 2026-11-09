# Advanced Web & API Penetration Testing — Local Security Audit Lab

> **Educational cybersecurity project | Windows 11 · Docker · Flask · OWASP Juice Shop**
>
> **Safety:** This project intentionally runs insecure applications. Test **only your own local lab**. Do not deploy the vulnerable mode to the internet or an untrusted network.

## Overview

This project documents a reproducible security assessment of **two deliberately vulnerable training targets**:

- **OWASP Juice Shop** — an established open-source web security training application.
- **A Flask REST API training lab** — a separate local API with JWT authentication, a SQLite database, and a switch between deliberately vulnerable and corrected behavior.

I used **Postman, Burp Suite, Nmap, Python, and OWASP ZAP** to map the attack surface, reproduce selected security weaknesses, and compare vulnerable and fixed responses. **This is a training/laboratory audit, not a production penetration test.** The Flask lab includes pre-existing vulnerable and corrected code paths; the project work centers on deployment, manual investigation, automation, remediation analysis, and validation.

## Project highlights

- Local, Docker-based setup with two isolated training targets.
- Manual HTTP interception and request replay using Burp Suite.
- Authentication and authorization testing using Postman.
- Eight automated Python checks in **vulnerable** and **fixed** modes.
- Before/after validation of SQL injection, BOLA, administrative authorization, stored XSS, and JWT validation.
- OWASP ZAP baseline scans and OWASP Juice Shop DOM XSS challenge.
- Evidence screenshots and a French LaTeX audit report.

## Architecture

```text
Windows 11
├── Postman / Burp Suite / Nmap / Python scripts
└── Docker Desktop
    ├── Juice Shop             127.0.0.1:3000
    └── Flask REST API         127.0.0.1:5000
        ├── JWT authentication
        └── SQLite database
```

**Scope:** `127.0.0.1` only. Each application is a distinct training target; Juice Shop does not use the Flask lab's database.

## Findings and retests

These are the **expected laboratory results**; the accompanying evidence shows results observed when the project was tested. `200` indicates an allowed request, `403` an authorization denial, and `401` an invalid authentication credential.

| ID | Finding | Vulnerable mode | Fixed mode |
|---|---|---|---|
| F01 | SQL injection in product search | Injected search returns 4 products | Returns 0 products |
| F02 | IDOR / Broken Object Level Authorization | Alice reads Bob's profile (`200`) | Denied (`403`) |
| F03 | Broken Function Level Authorization | Alice accesses admin stats (`200`) | Denied (`403`) |
| F04 | Stored XSS | Test script executes in browser | Content is HTML-escaped |
| F05 | JWT signature validation | Unsigned test token accepted (`200`) | Rejected (`401`) |
| F06 | JWT expiration validation | Expired test token accepted (`200`) | Rejected (`401`) |

The automation contains **eight checks**: the six scenarios above plus legitimate own-profile access and comment creation. `PASS` in vulnerable mode means the *insecure behavior was reproduced*, not that the system is secure. XSS execution is independently verified in a browser; the script checks for the presence of raw HTML.

## Tech stack

| Area | Tools |
|---|---|
| Test targets | OWASP Juice Shop, Flask, SQLite, JWT |
| Deployment | Docker Desktop, Docker Compose, WSL 2 |
| Manual testing | Burp Suite Community, Postman |
| Reconnaissance | Nmap, browser Developer Tools, Python |
| Scanning | OWASP ZAP baseline scan (passive checks) |
| Automation | Python, Requests, PyJWT |
| Reporting | LaTeX, JSON test evidence, screenshots |

## Quick start — Windows PowerShell

**Requirements:** Docker Desktop running with WSL 2, Python 3.10+, and PowerShell. Install Postman, Burp Suite and Nmap to reproduce the manual exercises.

```powershell
# From the project root
$env:LAB_MODE="vulnerable"
docker compose up --build -d
docker compose ps
```

Open the targets:

- Juice Shop: <http://127.0.0.1:3000>
- API inventory: <http://127.0.0.1:5000/api>
- API health: <http://127.0.0.1:5000/api/health>

Install the Python test dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r scripts\requirements.txt
```

### Run vulnerability-mode checks

```powershell
.\.venv\Scripts\python.exe scripts\run_tests.py --expect vulnerable --out evidence\automation\vulnerable.json
```

### Switch to fixed mode and rerun

```powershell
$env:LAB_MODE="fixed"
docker compose up -d --force-recreate audit-api
Invoke-RestMethod http://127.0.0.1:5000/api/health
.\.venv\Scripts\python.exe scripts\run_tests.py --expect fixed --out evidence\automation\fixed.json
```

The expected behavior is **8/8 matching checks in each mode**. Always confirm the observed output on your own setup. Recreating the API container resets its disposable demonstration database.

To stop the lab:

```powershell
docker compose down
```

## Postman collection

Import [`postman/AuditLab.postman_collection.json`](postman/AuditLab.postman_collection.json). This is the **portable exported collection**, not Postman's local workspace/cache folders.

The API ships with fake training accounts (Alice, Bob, and Admin). Their credentials are defined in the local training API and must **never** be reused for any real service. Do not publish live JWT values in screenshots.

## Evidence and reports

- [`evidence/recon/`](evidence/recon/) — container status, Nmap, endpoint inventory.
- [`evidence/burp/`](evidence/burp/) — interception, HTTP history, Repeater.
- [`evidence/api/`](evidence/api/) — Postman requests, responses, XSS and Juice Shop challenge.
- [`evidence/jwt/`](evidence/jwt/) — unsigned and expired-token checks.
- [`evidence/automation/`](evidence/automation/) — vulnerable/fixed JSON and screenshots.
- [`evidence/fixes/`](evidence/fixes/) — remediation examples and retests.
- [`evidence/zap/`](evidence/zap/) — curated ZAP screenshots (raw report files may remain local).
- [`report/`](report/) — French audit report (LaTeX; add the final PDF if cleared for publication).

Only sanitized evidence should be uploaded. ZAP baseline alerts require review and should not be represented as validated exploits without independent confirmation.

## Methodology and limitations

1. **Reconnaissance:** identify services, entry points and API functionality.
2. **Manual testing:** intercept requests and test authorization, injection, XSS and JWT behavior.
3. **Automation:** run repeatable local tests and save JSON results.
4. **Remediation analysis:** compare insecure and secure code paths.
5. **Retesting:** verify that original test cases are blocked in fixed mode while legitimate actions work.
6. **Reporting:** map confirmed findings to the OWASP Web Top 10 and OWASP API Security Top 10.

**Limitations:** This project uses a purposely vulnerable training application, fake user data, and a predefined set of scenarios. It does not establish the security of production applications. Juice Shop DOM XSS was demonstrated, **not remediated in Juice Shop**. The Flask `fixed` mode illustrates selected controls and is not a guarantee of complete security.

## References / acknowledgments

- [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP API Security Top 10](https://owasp.org/API-Security/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [PortSwigger Web Security Academy](https://portswigger.net/web-security)
- [OWASP ZAP](https://www.zaproxy.org/)

**Authorship note:** The training lab was supplied with example code and vulnerable/fixed modes. The work represented here consists of local setup, testing, evidence collection, analysis, and documentation. Modify this note to accurately reflect any original code/extensions you personally contributed.


