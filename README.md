# QuantumSentry

A TLS and post-quantum-cryptography (PQC) posture scanner built for the **PSB Cybersecurity Hackathon 2026** (Punjab National Bank problem statement).

It connects to an endpoint, captures the live TLS handshake, and extracts the protocol version, cipher suite, key-exchange group and certificate details. From those it builds a CERT-In-aligned **CBOM** (Cryptographic Bill of Materials), gives a PQC-readiness verdict and a 0–1000 security score, and shows everything in a 7-module web dashboard.

![Home dashboard](Screenshots/01_Home_Dashboard_KPIs_QuickScan.png)

## Components

| Folder | What it is |
|---|---|
| `backend/` | Go (Gin) REST API: JWT auth, bcrypt, RBAC (admin / auditor / viewer), SQLite scan history and audit trail, bulk scans (up to 20 targets, bounded concurrency). Serves the dashboard. |
| `scanner/` | Go CLI: dials a TLS endpoint, captures the handshake with libpcap/Npcap (gopacket), prints CBOM JSON to stdout. The backend runs it as a subprocess per scan. |
| `frontend/` | Vanilla JS dashboard (Chart.js, D3.js): asset inventory, discovery, CBOM analytics, PQC posture, cyber rating, PDF/JSON reports. |
| `Screenshots/` | UI screenshots. |

## Running it

**Requirements:** Go 1.26+, and for the scanner a packet-capture library: [Npcap](https://npcap.com/) on Windows (install in *WinPcap API-compatible mode*), `libpcap-dev` on Linux. Packet capture needs Administrator / root.

```bash
# 1. Configure secrets (never commit .env)
cp .env.example .env        # fill in QS_JWT_SECRET and the QS_*_PASSWORD values
set -a; . ./.env; set +a    # load them into the shell (Linux / WSL)

# 2. Build the scanner. The backend currently expects it at ../scanner/scanner.exe
cd scanner && go build -o scanner.exe . && cd ..

# 3. Build and run the backend (must be started from inside backend/)
cd backend && go build -o server . && ./server
```

Open http://localhost:8080 and log in with one of the accounts you set in `.env`.

### Configuration

All settings come from environment variables. See [`.env.example`](.env.example).

| Variable | Purpose |
|---|---|
| `QS_JWT_SECRET` | HS256 signing key (32+ random characters, e.g. `openssl rand -hex 32`). |
| `QS_REQUIRE_JWT_SECRET` | `true`: refuse to start without `QS_JWT_SECRET` (production). Otherwise a random per-run secret is generated with a warning (development; logins reset on restart). |
| `QS_ADMIN_PASSWORD`, `QS_AUDITOR_PASSWORD`, `QS_VIEWER_PASSWORD` | Seed passwords. An account is created on first start only if its variable is set. There are no built-in default passwords. |

### Roles

| Role | Can do |
|---|---|
| `admin` | Everything: scan, bulk scan, history, audit log, dashboards |
| `auditor` | Read-only: history, audit log, dashboards (no scanning) |
| `viewer` | Run scans and see results (no history or audit log) |

### Known limitations (being worked on)

- The backend calls the scanner at the fixed path `../scanner/scanner.exe` and doesn't pass a capture interface. The scanner's default interface is a Windows Npcap device, so **scans from the dashboard currently only work on Windows**. Linux and Docker support is the next step.
- The backend has to be started from `backend/`, because it serves the dashboard from `../frontend/`.

## Tech stack

Go · Gin · JWT (golang-jwt) · bcrypt · SQLite (modernc, pure Go) · gopacket + libpcap/Npcap · JavaScript · Chart.js · D3.js
