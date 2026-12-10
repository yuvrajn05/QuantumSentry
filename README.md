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

**Requirements:** Go 1.26+. For packet capture the scanner needs a capture library and privileges: [Npcap](https://npcap.com/) on Windows (install in *WinPcap API-compatible mode*, run as Administrator), or `libpcap-dev` on Linux/WSL. Without them the scanner still works: it warns and runs a TLS-only scan (everything except `supported_groups`).

**Linux / WSL**

```bash
# 1. Configure secrets (never commit .env)
cp .env.example .env        # fill in QS_JWT_SECRET and the QS_*_PASSWORD values
set -a; . ./.env; set +a

# 2. Build the scanner, and let it capture packets without running as root
sudo apt install libpcap-dev
cd scanner && go build -o scanner . && cd ..
sudo setcap cap_net_raw=eip scanner/scanner   # optional: only the scanner gets raw-socket access

# 3. Build and run the backend (start it from inside backend/)
cd backend && go build -o server . && ./server
```

**Windows (PowerShell as Administrator):** the same steps, but with `go build -o scanner.exe .` and `go build -o server.exe .`, and set the variables with `$env:NAME = "value"`.

Open http://localhost:8080 and log in with one of the accounts you set in `.env`.

The scanner also works on its own:

```bash
./scanner/scanner example.com:443                # auto-detects the capture interface
./scanner/scanner --iface eth0 example.com:443   # choose the interface
./scanner/scanner --no-capture example.com:443   # TLS only, no privileges needed
```

### Configuration

All settings come from environment variables. See [`.env.example`](.env.example).

| Variable | Purpose |
|---|---|
| `QS_JWT_SECRET` | HS256 signing key (32+ random characters, e.g. `openssl rand -hex 32`). |
| `QS_REQUIRE_JWT_SECRET` | `true`: refuse to start without `QS_JWT_SECRET` (production). Otherwise a random per-run secret is generated with a warning (development; logins reset on restart). |
| `QS_ADMIN_PASSWORD`, `QS_AUDITOR_PASSWORD`, `QS_VIEWER_PASSWORD` | Seed passwords. An account is created on first start only if its variable is set. There are no built-in default passwords. |
| `QS_SCANNER_PATH` | Scanner binary. Default `../scanner/scanner` (`../scanner/scanner.exe` on Windows). |
| `QS_CAPTURE_IFACE` | Capture interface passed to the scanner. Default: auto-detected per target. |
| `QS_SCANNER_NO_CAPTURE` | `true`: TLS-only scans, so no packet-capture privileges are needed. |

### Roles

| Role | Can do |
|---|---|
| `admin` | Everything: scan, bulk scan, history, audit log, dashboards |
| `auditor` | Read-only: history, audit log, dashboards (no scanning) |
| `viewer` | Run scans and see results (no history or audit log) |

### Known limitations

- The backend has to be started from `backend/`, because it serves the dashboard from `../frontend/`.
- `supported_groups` comes from the scanner's own ClientHello (what the scanner offered), captured on the wire. The server's choice is `selected_group`.

## Tech stack

Go · Gin · JWT (golang-jwt) · bcrypt · SQLite (modernc, pure Go) · gopacket + libpcap/Npcap · JavaScript · Chart.js · D3.js
