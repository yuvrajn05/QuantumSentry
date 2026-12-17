# QuantumSentry

[![CI](https://github.com/yuvrajn05/QuantumSentry/actions/workflows/ci.yml/badge.svg)](https://github.com/yuvrajn05/QuantumSentry/actions/workflows/ci.yml)

A TLS and post-quantum-cryptography (PQC) readiness scanner, built for the **PSB Cybersecurity Hackathon 2026** (Punjab National Bank problem statement).

Give it a `host:port`. It performs a real TLS handshake, captures the handshake packets, and records the protocol version, cipher suite, key-exchange group and certificate details. From that it builds a CERT-In-aligned **CBOM** (Cryptographic Bill of Materials), decides whether the endpoint is quantum-safe, hybrid or vulnerable, gives it a 0–1000 score, and shows the whole estate in a 7-module dashboard.

**Live demo:** https://quantumsentry-demo.onrender.com (no sign-up)

The demo opens on a scrolling page that explains the project around a live scan box: the quantum threat, how sites are graded, how the system is built, then the dashboard. Type any public site and it runs a real handshake. **Open the dashboard** gives you a guest session (`viewer` role) that starts empty and sees only the scans you run; scan up to 20 sites at once, or load an example set (global tech, Indian banks, government sites).

Limits on the demo: port 443 only, public IP addresses only, 10 scans a minute. It runs on Render's free tier, so the first visit after a quiet spell takes about a minute while the service wakes up, and scan data resets whenever it restarts.

![Story page with a live scan of cloudflare.com](Screenshots/01_Story_Live_Scan.png)

## Features

**Backend (Go, Gin)**
- REST API with JWT authentication (HS256), bcrypt password hashing and role-based access control: `admin`, `auditor`, `viewer`.
- SQLite scan history, and an audit trail of every login, scan, history and audit request. Admins and auditors can view it in the dashboard and export it as CSV.
- Bulk scans: up to 20 targets per request, deduplicated, at most 3 running at a time (a bounded goroutine pool).
- Verdicts, risk tiers and a 0–1000 score per endpoint, plus an enterprise-wide rating.
- Asset discovery at scan time: A/AAAA, NS and MX records (walking up to the zone apex) and the `Server` / `X-Powered-By` headers, read from the same IP the scanner connected to.
- Hardening for public deployments, all optional and set with environment variables: a public-IP-only mode that refuses private, loopback and cloud-metadata addresses and pins the resolved IP (no DNS rebinding), a cap of 4 scanner processes server-wide, a per-user rate limit (token bucket), a scan allowlist, and one-click guest sessions that each see only their own scans.

**Scanner (Go, gopacket)**
- Dials the target with `crypto/tls` and captures the handshake with libpcap (Linux) or Npcap (Windows).
- Extracts the TLS version, cipher suite, negotiated key-exchange group (including hybrid ML-KEM groups such as `X25519MLKEM768`), SNI and the server certificate (subject, issuer, validity, key type and size, signature algorithm).
- Writes a CBOM (JSON) to stdout. The backend runs it as a subprocess with a 20 s timeout.
- Falls back to TLS-only scanning, with a warning, when it can't capture packets.

**Dashboard (vanilla JS, Chart.js, D3.js)**
- A story page at `/` that explains the project around a live scan, and the dashboard at `/app`.
- 7 modules: Home, Asset Inventory, Asset Discovery, CBOM analytics, PQC Posture, Cyber Rating, Reporting. Every panel is built from scans; nothing is pre-filled.
- Certificate-expiry tracking, risk tiers, a D3 network map (zone, hosts, IPs, nameservers), search on the inventory and discovery tables, and PDF, JSON and CSV export.

## Architecture

```mermaid
flowchart LR
    U[Browser<br/>dashboard] -- "HTTPS + JWT" --> API

    subgraph Container["Docker container (non-root)"]
        API["Go / Gin API<br/>auth · RBAC · audit<br/>rate limit · SSRF guard"]
        SC["scanner binary<br/>crypto/tls + gopacket"]
        DB[("SQLite<br/>scans · audit_log · users")]
        API -- "exec per scan<br/>(20 s timeout)" --> SC
        SC -- "CBOM JSON<br/>on stdout" --> API
        API <--> DB
    end

    SC -- "TLS handshake" --> T["Target<br/>host:port"]
    SC -. "packet capture<br/>(libpcap, NET_RAW)" .-> T
```

The scanner is a separate binary, not a library call, for two reasons:
- **Least privilege:** only the scanner needs the raw-socket capability for packet capture, so the web server never holds it.
- **Standalone use:** the scanner can be used on its own from the command line.

What happens during one scan:

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as API
    participant S as Scanner
    participant T as Target
    B->>A: GET /scan?target=example.com:443 (Bearer JWT)
    A->>A: check role, validate target, rate limit
    A->>A: resolve host, refuse non-public IPs (public-only mode)
    A->>S: exec scanner --connect <ip> -- example.com:443
    S->>S: start packet capture (BPF filter on the target)
    S->>T: TLS handshake
    T-->>S: ServerHello, certificates
    S->>S: parse captured ClientHello, build CBOM
    S-->>A: CBOM JSON (exit 0)
    A->>T: DNS records + HEAD / on the same IP (discovery)
    A->>A: verdict + score, save to SQLite, write audit row
    A-->>B: CBOM JSON
```

## Results

Every number below comes from a command we ran. The command is shown with each result.

### Bulk-scan benchmark

The benchmark uses [`scripts/bench.sh`](scripts/bench.sh). It logs in, sends the same bulk scan through the API several times, and reports each run plus min/median/max. The times include the HTTP round trip.

**20 targets on one machine** (20 local TLS servers, no network latency), 5 runs per mode:

```bash
QS_USER=admin QS_PASSWORD=… scripts/bench.sh http://127.0.0.1:18090 targets-local.txt 5
```

| Mode | min | median | max | Succeeded |
|---|---|---|---|---|
| Live handshake capture | 3.08 s | **3.09 s** | 3.11 s | 20/20 every run |
| TLS-only (`QS_SCANNER_NO_CAPTURE=true`) | 0.07 s | **0.08 s** | 0.08 s | 20/20 every run |

Capture costs about 0.44 s per scan. The scanner waits 200 ms for the capture to start, then up to 500 ms after the handshake to catch the ClientHello. With at most 3 scans running at a time, 20 targets take 7 rounds × ~0.44 s ≈ 3.1 s, which matches the measurement.

**5 real public sites through the live demo** (TLS-only, Render's Singapore region, measured on 11 Dec 2026 from this project's cloud development environment, with the read-only account the demo had then), 5 runs, 35 s apart to stay under the rate limit:

```bash
scripts/bench.sh https://quantumsentry-demo.onrender.com targets-demo.txt 5
```

| min | median | max | Succeeded |
|---|---|---|---|
| 1.19 s | **1.38 s** | 1.49 s | 5/5 every run |

A plain `GET /healthz` from the same client took 0.40–0.67 s, so roughly half of each run is network round trip.

### What the live scans found

A scan of 10 public sites ([`targets-live.txt`](targets-live.txt)) through the live demo on 12 Dec 2026, in a guest session:

```bash
B=https://quantumsentry-demo.onrender.com
T=$(curl -fsS -X POST $B/auth/demo | python3 -c 'import json,sys;print(json.load(sys.stdin)["token"])')
curl -fsS -X POST $B/scan/bulk -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
  -d "{\"targets\":$(python3 -c 'import json;print(json.dumps(open("targets-live.txt").read().split()))')}" >/dev/null
curl -fsS $B/assets -H "Authorization: Bearer $T"      # per-site results below
curl -fsS $B/cyber-rating -H "Authorization: Bearer $T" # "enterprise_score":560
```

All 10 use TLS 1.3. They differ in the key exchange:

| Site | Key exchange (`selected_group`) | Cipher suite | Tier | Score |
|---|---|---|---|---|
| google.com | `X25519MLKEM768` (hybrid) | `TLS_AES_128_GCM_SHA256` | Standard | 700 |
| cloudflare.com | `X25519MLKEM768` (hybrid) | `TLS_AES_128_GCM_SHA256` | Standard | 700 |
| microsoft.com | `X25519MLKEM768` (hybrid) | `TLS_AES_256_GCM_SHA384` | Standard | 700 |
| apple.com | `X25519MLKEM768` (hybrid) | `TLS_AES_128_GCM_SHA256` | Standard | 700 |
| wikipedia.org | `X25519MLKEM768` (hybrid) | `TLS_AES_128_GCM_SHA256` | Standard | 700 |
| hdfcbank.com | `X25519MLKEM768` (hybrid) | `TLS_AES_128_GCM_SHA256` | Standard | 700 |
| github.com | `X25519` (classical only) | `TLS_AES_128_GCM_SHA256` | Legacy | 350 |
| onlinesbi.sbi | `secp384r1` (classical only) | `TLS_AES_128_GCM_SHA256` | Legacy | 350 |
| icicibank.com | `secp384r1` (classical only) | `TLS_AES_256_GCM_SHA384` | Legacy | 350 |
| india.gov.in | `secp384r1` (classical only) | `TLS_AES_128_GCM_SHA256` | Legacy | 350 |

Overall score for the 10: **560 / 1000** (Standard), the average of the per-site scores.

Hybrid means X25519 and ML-KEM-768 combined, so an attacker has to break both. The 4 classical sites use elliptic-curve key exchange alone, so recorded traffic could be decrypted later by a large quantum computer ("harvest now, decrypt later"). Of the three Indian banks, only HDFC already negotiates hybrid. An earlier 5-site scan on 11 Dec found the same result for google.com, cloudflare.com, wikipedia.org and github.com, and found `example.com` hybrid. No site can get "Post-Quantum Safe" from this scanner (see [Known limitations](#known-limitations)).

### Testing

| Module | Coverage | Notes |
|---|---|---|
| backend | 80.2% | `go test -race -cover ./...` (measured 17 Dec 2026) |
| scanner | 36.1% | the rest is live capture and networking, which unit tests don't reach; the benchmark runs above exercise it end to end |
| scanner/cbom | 67.8% | |

The ClientHello parsers handle untrusted bytes off the wire, so they are fuzzed. A 2-minute local run executed 9,430,519 inputs without a crash, and CI fuzzes for 30 s on every push. The first fuzz run found a real out-of-bounds read within a second, which is fixed. The crashing input is kept in `testdata/fuzz/` as a regression test.

## Running it

### With Docker (recommended)

```bash
cp .env.example .env          # set QS_JWT_SECRET (openssl rand -hex 32) and the QS_*_PASSWORD values
docker compose up --build     # then open http://localhost:8080
```

- **One image:** the backend, scanner and dashboard come from a multi-stage build. Go and `libpcap-dev` compile the binaries; the final image is Debian slim with just the binaries (198 MB).
- **Least privilege:**
  - Runs as a non-root user.
  - Compose drops every Linux capability and adds back only `NET_RAW`.
  - Only the scanner binary carries `cap_net_raw` (`setcap`), so the web server process has none.
- **Data:** scan history lives in the `qs-data` named volume, so it survives `docker compose down` and rebuilds.
- **Health check:** `GET /healthz` checks the database connection.
- **No default secret:** the image refuses to start without a real `QS_JWT_SECRET` (`QS_REQUIRE_JWT_SECRET=true`).

### On Kubernetes (kind)

The manifests in [`k8s/`](k8s/) run the same image on a local [kind](https://kind.sigs.k8s.io/) cluster. You need Docker, `kind` and `kubectl`.

```bash
kind create cluster --name qs
docker build -t quantumsentry:dev .
kind load docker-image quantumsentry:dev --name qs   # copy the local image into the cluster

kubectl apply -f k8s/namespace.yaml
kubectl -n quantumsentry create secret generic quantumsentry-secrets \
  --from-literal=QS_JWT_SECRET="$(openssl rand -hex 32)" \
  --from-literal=QS_ADMIN_PASSWORD='choose-a-password'
kubectl apply -f k8s/

kubectl -n quantumsentry rollout status deployment/quantumsentry
kubectl -n quantumsentry port-forward service/quantumsentry 8080:80   # then open http://localhost:8080
```

| File | What it does |
|---|---|
| `namespace.yaml` | Puts everything in a `quantumsentry` namespace, so `kubectl delete namespace quantumsentry` removes it all. |
| `configmap.yaml` | Non-secret settings, passed in as environment variables. |
| *(Secret)* | Created with `kubectl create secret` above, so no secret is ever stored in the repo. |
| `pvc.yaml` | A 1 GiB volume for the SQLite database, so data survives pod restarts. |
| `deployment.yaml` | Runs one pod: non-root user, read-only root filesystem, all capabilities dropped except `NET_RAW`, CPU/memory limits, and readiness and liveness probes on `/healthz`. |
| `service.yaml` | A stable in-cluster address for the pod. |

CI runs [`scripts/k8s-test.sh`](scripts/k8s-test.sh) on every push. It deploys these manifests to a fresh kind cluster, logs in and runs a scan with packet capture through the Service. Then it deletes the pod and checks that the scan history survives on the volume. You can run the same script locally after `docker build -t quantumsentry:dev .`

Design choices:
- **One replica, `Recreate` updates:** SQLite is one file with one writer. Running more replicas would need a server database first.
- **`allowPrivilegeEscalation` stays on:** setting it to `false` turns on Linux's `no_new_privs`, which stops the scanner's file capability from working. The scanner then prints `packet capture unavailable … Operation not permitted` and falls back to TLS-only scans. I checked this with `docker run --security-opt no-new-privileges`.

### Without Docker

**Requirements:** Go 1.26+. For packet capture you also need libpcap (`libpcap-dev` on Linux/WSL) or [Npcap](https://npcap.com/) on Windows (install it in *WinPcap API-compatible mode* and run as Administrator). Without them the scanner still works: it warns and runs a TLS-only scan.

```bash
# 1. Configure secrets (never commit .env)
cp .env.example .env
set -a; . ./.env; set +a

# 2. Build the scanner and let only it capture packets
sudo apt install libpcap-dev
(cd scanner && go build -o scanner .)
sudo setcap cap_net_raw=eip scanner/scanner

# 3. Build and run the backend from inside backend/
cd backend && go build -o server . && ./server      # http://localhost:8080
```

On Windows (PowerShell as Administrator) the steps are the same, with `scanner.exe` and `server.exe` and `$env:NAME = "value"`.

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
| `QS_REQUIRE_JWT_SECRET` | `true`: refuse to start without `QS_JWT_SECRET`. Otherwise a random per-run secret is generated with a warning (development only: logins reset on restart). |
| `QS_ADMIN_PASSWORD`, `QS_AUDITOR_PASSWORD`, `QS_VIEWER_PASSWORD` | Seed passwords. An account is created on first start only if its variable is set. There are no built-in passwords. |
| `QS_SCANNER_PATH` | Scanner binary. Default `../scanner/scanner` (`.exe` on Windows). |
| `QS_CAPTURE_IFACE` | Capture interface. Default: auto-detected per target. |
| `QS_SCANNER_NO_CAPTURE` | `true`: TLS-only scans, no capture privileges needed. |
| `QS_DB_PATH` | SQLite file. Default `./quantumsentry.db` (`/data/quantumsentry.db` in Docker). |
| `QS_FRONTEND_DIR` | Dashboard files. Default `../frontend`. |
| `PORT` | Listen port. Default `8080`. |
| `QS_SCAN_ALLOWLIST` | Comma-separated `host:port` list. When set, only these targets can be scanned. |
| `QS_SCAN_RATE_PER_MIN` | Scans allowed per user per minute (a bulk scan counts one per target). Unset: no limit. |
| `QS_SCAN_PUBLIC_ONLY` | `true`: any host can be scanned, but only on port 443 and only if it resolves to a public IP. The scanner is told which IP to connect to, so DNS can't change between the check and the scan. |
| `QS_DEMO_SESSIONS` | `true`: `POST /auth/demo` returns a guest token (`viewer` role, 24 h). Each guest sees only its own scans. At most 30 new guests a minute. |
| `QS_DEMO_PASSWORD` | Seeds a `demo` account with the `viewer` role. |
| `QS_DEMO_SEED_SCANS` | `true`: scan every allowlisted target once at startup, so the dashboard has data. |

### Roles

| Role | Scan | Dashboards | Scan history and full CBOMs | Audit log |
|---|---|---|---|---|
| `admin` | ✓ | ✓ | ✓ | ✓ |
| `auditor` | | ✓ | ✓ | ✓ |
| `viewer` | ✓ | ✓ (latest result per asset, with its full CBOM) | | |
| guest (`demo-…`, a viewer) | ✓ | ✓ (own scans only) | | |

### API

| Method and path | Roles | Purpose |
|---|---|---|
| `POST /auth/login` | public | Username and password → JWT (24 h) |
| `POST /auth/demo` | public, when `QS_DEMO_SESSIONS=true` | A new guest session → JWT (24 h) |
| `GET /auth/me` | any signed-in user | Current username and role |
| `GET /healthz` | public | Health check (database ping) |
| `GET /scan?target=host:port` | admin, viewer | Scan one endpoint, return its CBOM |
| `POST /scan/bulk` | admin, viewer | `{"targets":[...]}`, up to 20 |
| `GET /history`, `GET /history/:id` | admin, auditor | Scan list, one full CBOM |
| `GET /audit` | admin, auditor | Latest 200 audit entries |
| `GET /assets` | all roles | Latest result per host: TLS, certificate, DNS records, server software |
| `GET /cbom/:id` | all roles | One full CBOM (guests: only their own) |
| `GET /stats`, `/posture`, `/cbom/summary`, `/cyber-rating` | all roles | Dashboard aggregates |

### Score tiers

One threshold table in `backend/aggregate.go` drives both the PQC Posture and Cyber Rating views:

| Tier | Score | Example |
|---|---|---|
| Elite-PQC | ≥ 800 | Pure ML-KEM key exchange over TLS 1.3 (950) |
| Standard | 400–799 | Hybrid ML-KEM over TLS 1.3 (700) |
| Legacy | 200–399 | Classical key exchange over TLS 1.3 (350) |
| Critical | < 200 | Classical key exchange over TLS 1.2 or older (150) |

## Security notes

- **Secrets:** there are no default passwords or keys in the code. Accounts and the JWT key come from environment variables, and `.env` is git-ignored.
- **Command execution:** scan targets are validated (`host:port`, port 1–65535, no leading `-`, no spaces or slashes). They are passed to the scanner after `--` as a separate argument, never through a shell.
- **Least privilege:** a non-root container, and the raw-socket capability only on the scanner binary.
- **Public demo (SSRF):** the demo scans any site, so it must not become a way to reach the server's own network. In public-only mode the API resolves the host first, refuses loopback, private, link-local (including the `169.254.169.254` cloud-metadata address), CGNAT, documentation and other non-public ranges, and passes the checked IP to the scanner with `--connect`. SNI and certificate checks still use the hostname. Only port 443 is allowed, at most 4 scanner processes run at once, and each user is rate limited.
- **Guest isolation:** guest tokens carry a random `demo-…` username, and every read (history, aggregates, `/assets`, `/cbom/:id`) is filtered to that owner.
- **Audit log display:** audit entries are HTML-escaped (targets come from user input). CSV export neutralises spreadsheet formulas (`=`, `+`, `-`, `@`).
- **Dependencies:** `govulncheck` runs in CI. It has already caught vulnerable versions of Go itself and of `golang.org/x/net`, both upgraded.

## Tests and CI

```bash
# from the repository root
(cd backend && go test -race ./...)
(cd scanner && go test -race ./...)                                  # needs libpcap-dev
(cd scanner && go test -run='^$' -fuzz=FuzzExtract -fuzztime=30s .)  # fuzz the ClientHello parsers
docker compose build && scripts/smoke-test.sh quantumsentry:latest
```

- **backend:**
  - JWT and login, and the auth middleware.
  - The role matrix for every protected route.
  - Target validation, the allowlist and the rate limit.
  - The public-IP check (private, loopback, metadata and IPv6 ranges), that the checked IP reaches the scanner, and that guests see only their own scans and CBOMs.
  - Discovery: the walk up to the zone apex, and that the `Server` header is read from the given IP (against a local TLS server, no internet needed).
  - That only real scanner output is stored. A fake scanner binary stands in for the real one, so the tests need no network.
  - Bulk-scan limits, verdict and tier logic, audit-log naming.
  - A 50-writer / 50-reader SQLite concurrency test.
- **scanner:** the ClientHello parsers on a real `crypto/tls` handshake, on every truncated prefix, and under fuzzing. Also the CBOM algorithm, key-state and scan-ID helpers.
- **Docker smoke test:** starts the image with all capabilities dropped except `NET_RAW`, waits for the health check, then checks login and authorisation over HTTP.

[GitHub Actions](.github/workflows/ci.yml) runs on every push and pull request, on pinned `ubuntu-24.04` runners:
1. gofmt, `go vet`, build, tests with the race detector, and a 30 s fuzz run for each module.
2. `govulncheck` for each module.
3. A Docker image build (with layer caching) and the smoke test.

## Deploying the public demo (Render)

[`render.yaml`](render.yaml) describes the demo as a Render Blueprint. To deploy it:
1. In Render, choose **New > Blueprint** and pick this repository.

Render builds the Dockerfile and generates the JWT secret.

How the demo is set up:
- **Open but guarded:** guest sessions (`QS_DEMO_SESSIONS`), any public site on port 443 (`QS_SCAN_PUBLIC_ONLY`), 10 scans a minute per guest, and new guests rate limited.
- **TLS-only scanning:** free Render instances may not grant the raw-socket capability. So the demo uses `/app/scanner-nocap` (the same scanner without its file capability) with TLS-only scanning.
- **Nothing stored long-term:** free instances sleep when idle and have no persistent disk, so scans vanish on restart. Each guest starts empty anyway.

## Known limitations

- A live scan can't return "Post-Quantum Safe". That verdict needs a pure ML-KEM group (`MLKEM768` etc.), but the scanner uses Go's `crypto/tls`, which only offers hybrid groups such as `X25519MLKEM768`. Hybrid PQ is the best result a scan can return.
- `supported_groups` is what the scanner itself offered in its ClientHello, captured on the wire. It isn't the server's list. The server's choice is `selected_group`.
- Discovery only knows what one scan can see: the host's own DNS records, the leaf certificate and the HTTP headers. It does not enumerate subdomains.
- Without Docker, start the backend from `backend/` (or set `QS_FRONTEND_DIR` and `QS_DB_PATH`).

## Screenshots

<details>
<summary>Dashboard modules (click to expand)</summary>

Taken from the live demo on 12 Dec 2026 in a guest session, after scanning 10 real sites through the dashboard.

| | |
|---|---|
| ![Home](Screenshots/03_Home_Dashboard.png) | ![Inventory](Screenshots/04_Asset_Inventory.png) |
| ![Discovery: domains](Screenshots/05_Asset_Discovery_Domains.png) | ![Discovery: certificates](Screenshots/06_Asset_Discovery_Certificates.png) |
| ![Network map](Screenshots/07_Asset_Discovery_Network_Map.png) | ![CBOM analytics](Screenshots/08_CBOM_Analytics.png) |
| ![PQC posture](Screenshots/09_Posture_of_PQC.png) | ![Cyber rating](Screenshots/10_Cyber_Rating.png) |
| ![Reporting](Screenshots/11_Reporting.png) | ![Audit log (admin)](Screenshots/22_Audit_Log_Viewer_CSV_Export.png) |
| ![The whole story page](Screenshots/02_Story_Full_Page.png) | |

</details>

## Tech stack

Go · Gin · JWT (golang-jwt) · bcrypt · SQLite (modernc, pure Go) · gopacket + libpcap/Npcap · Docker · Kubernetes (kind) · GitHub Actions · Render · JavaScript · Chart.js · D3.js · jsPDF
