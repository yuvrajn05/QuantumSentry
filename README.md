# QuantumSentry

[![CI](https://github.com/yuvrajn05/QuantumSentry/actions/workflows/ci.yml/badge.svg)](https://github.com/yuvrajn05/QuantumSentry/actions/workflows/ci.yml)

A TLS and post-quantum-cryptography (PQC) posture scanner built for the **PSB Cybersecurity Hackathon 2026** (Punjab National Bank problem statement).

It connects to an endpoint, captures the live TLS handshake, and extracts the protocol version, cipher suite, key-exchange group and certificate details. From those it builds a CERT-In-aligned **CBOM** (Cryptographic Bill of Materials), gives a PQC-readiness verdict and a 0–1000 security score, and shows everything in a 7-module web dashboard.

**Live demo:** https://quantumsentry-demo.onrender.com (user `demo`, password `QuantumDemo2026`)

The demo account is read-only (`viewer` role) and can scan a short allowlist of public sites, up to 10 scans a minute. It runs on Render's free tier, so the first visit after a quiet spell takes about a minute while the service wakes up, and scan data resets whenever it restarts. See [Deploying the public demo](#deploying-the-public-demo-render).

![Home dashboard](Screenshots/01_Home_Dashboard_KPIs_QuickScan.png)

## Components

| Folder | What it is |
|---|---|
| `backend/` | Go (Gin) REST API: JWT auth, bcrypt, RBAC (admin / auditor / viewer), SQLite scan history and audit trail, bulk scans (up to 20 targets, bounded concurrency). Serves the dashboard. |
| `scanner/` | Go CLI: dials a TLS endpoint, captures the handshake with libpcap/Npcap (gopacket), prints CBOM JSON to stdout. The backend runs it as a subprocess per scan. |
| `frontend/` | Vanilla JS dashboard (Chart.js, D3.js): asset inventory, discovery, CBOM analytics, PQC posture, cyber rating, PDF/JSON reports. |
| `Screenshots/` | UI screenshots. |

## Running with Docker (recommended)

```bash
cp .env.example .env          # set QS_JWT_SECRET (openssl rand -hex 32) and the QS_*_PASSWORD values
docker compose up --build     # then open http://localhost:8080
```

- One image holds the backend, the scanner and the dashboard. It's a multi-stage build: Go and `libpcap-dev` compile the binaries, and the final image is Debian slim with just the binaries (189 MB).
- Runs as a non-root user. Compose drops all Linux capabilities and adds back only `NET_RAW`. Only the scanner binary carries `cap_net_raw` (`setcap`), so the web server process itself has no capabilities.
- Scan history is stored in the `qs-data` named volume, so it survives `docker compose down` and rebuilds.
- `GET /healthz` is used for the container health check.
- The container needs `NET_RAW`. Without it the scanner binary can't start, because Linux won't run a binary whose file capability it can't grant.
- The image sets `QS_REQUIRE_JWT_SECRET=true`, so it refuses to start without a real `QS_JWT_SECRET`.

## Running it (without Docker)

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
| `QS_DB_PATH` | SQLite file. Default `./quantumsentry.db` (`/data/quantumsentry.db` in Docker). |
| `QS_FRONTEND_DIR` | Dashboard files. Default `../frontend`. |
| `PORT` | Listen port. Default `8080`. |
| `QS_SCAN_ALLOWLIST` | Comma-separated `host:port` list. When set, only these targets can be scanned. |
| `QS_SCAN_RATE_PER_MIN` | Scans allowed per user per minute (a bulk scan counts one per target). Unset: no limit. |
| `QS_DEMO_PASSWORD` | Seeds a `demo` account with the `viewer` role. |
| `QS_DEMO_SEED_SCANS` | `true`: scan every allowlisted target once at startup, so the dashboard has data. |

### Roles

| Role | Can do |
|---|---|
| `admin` | Everything: scan, bulk scan, history, audit log, dashboards |
| `auditor` | Read-only: history, audit log, dashboards (no scanning) |
| `viewer` | Run scans and see results (no history or audit log) |

### Known limitations

- Without Docker, start the backend from `backend/` (or set `QS_FRONTEND_DIR` and `QS_DB_PATH`).
- `supported_groups` comes from the scanner's own ClientHello (what the scanner offered), captured on the wire. The server's choice is `selected_group`.

## Deploying the public demo (Render)

[`render.yaml`](render.yaml) describes the demo as a Render Blueprint: in the Render dashboard choose **New > Blueprint**, pick this repository, and enter a password for the `demo` account when asked. Render builds the Dockerfile and generates the JWT secret.

The demo is locked down with the settings above: a `demo` account with the read-only `viewer` role, a short scan allowlist, and a rate limit. Free Render instances may not grant the raw-socket capability, so the demo uses `/app/scanner-nocap` (the scanner without its file capability) with TLS-only scanning. Free instances also sleep when idle (the first request takes about a minute) and have no persistent disk, so the demo re-scans its allowlist at every start.

## Tests and CI

```bash
# run from the repository root
(cd backend && go test -race ./...)
(cd scanner && go test -race ./...)                              # needs libpcap-dev
(cd scanner && go test -run='^$' -fuzz=FuzzExtract -fuzztime=30s .)  # fuzz the ClientHello parsers
docker compose build && scripts/smoke-test.sh quantumsentry:latest
```

- **backend:** JWT and login, the auth middleware, the role matrix for every protected route, scan target validation, scan persistence (a fake scanner binary stands in for the real one), bulk-scan limits, and the verdict/tier/score logic.
- **scanner:** the ClientHello parsers on a real `crypto/tls` handshake, on every truncated prefix, and under fuzzing; CBOM algorithm, key-state and scan-ID helpers.
- **Docker smoke test:** starts the image with dropped capabilities, waits for the health check, and checks login and authorization over HTTP.

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push and pull request: gofmt, `go vet`, build, tests with the race detector and a 30 s fuzz run for each module, `govulncheck`, then a Docker image build and the smoke test.

## Tech stack

Go · Gin · JWT (golang-jwt) · bcrypt · SQLite (modernc, pure Go) · gopacket + libpcap/Npcap · Docker · GitHub Actions · JavaScript · Chart.js · D3.js
