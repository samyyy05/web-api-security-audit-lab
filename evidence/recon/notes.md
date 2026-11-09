
# Reconnaissance — Technical Notes

## Test Environment
- OS: Windows 11
- Deployment: Docker Desktop
- Targets:
  - http://127.0.0.1:3000
  - http://127.0.0.1:5000
- Date of assessment: [04/11/2026]
- Scope: Local laboratory only

## Test 1 — Network Scanning
Tool: Nmap

Command:
nmap -sT -sV -Pn -p 3000,5000 127.0.0.1

Observed results:
- Port 3000: [STATE AND SERVICE]
- Port 5000: [STATE AND SERVICE]

Evidence:
- nmap.txt
- 02-nmap-scan.png

## Test 2 — API Mapping
Methods:
- Manual browser exploration
- Endpoint inventory
- Python reconnaissance

Findings:
- [NUMBER] API endpoints identified
- JWT authentication observed on protected routes
- Public product and comment retrieval endpoints

Evidence:
- api-inventory.json
- 03-api-inventory.png
- 05-python-recon.png

## Conclusion
The local web and API attack surfaces were mapped
and prepared for manual security testing.
