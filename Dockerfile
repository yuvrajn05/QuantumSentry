# syntax=docker/dockerfile:1
# check=skip=SecretsUsedInArgOrEnv
#
# (SecretsUsedInArgOrEnv is skipped because it only matches the NAME
#  QS_REQUIRE_JWT_SECRET, whose value is the flag "true". Real secrets come
#  from the environment at run time, never from the image.)
#
# QuantumSentry: backend API + TLS scanner + dashboard in one image.
# The backend runs the scanner as a subprocess per scan, so both binaries
# live in the same container.

# ── Stage 1: build ────────────────────────────────────────────────────────────
FROM golang:1.26-bookworm AS build

# The scanner uses libpcap through cgo, so it needs the headers to compile.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Download modules first, in their own layer: this layer is cached and only
# rebuilt when go.mod/go.sum change, not on every source edit.
COPY backend/go.mod backend/go.sum backend/
COPY scanner/go.mod scanner/go.sum scanner/
RUN cd backend && go mod download && cd ../scanner && go mod download

COPY backend/ backend/
COPY scanner/ scanner/

# Backend: pure Go (SQLite via modernc), so a static binary without cgo.
RUN cd backend && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server .
# Scanner: needs cgo for libpcap; linked dynamically against libpcap.so.
RUN cd scanner && CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/scanner .

# ── Stage 2: runtime ──────────────────────────────────────────────────────────
FROM debian:bookworm-slim

# libpcap0.8: runtime library for the scanner. curl: for the HEALTHCHECK.
# libcap2-bin is only needed for setcap below and is removed again.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libpcap0.8 curl ca-certificates libcap2-bin \
 && rm -rf /var/lib/apt/lists/*

# Unprivileged user that owns the data directory.
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin qs \
 && mkdir -p /app /data && chown qs:qs /data

WORKDIR /app
COPY --from=build /out/server /app/server
COPY --from=build /out/scanner /app/scanner
# Same binary without the capability below, for platforms that don't grant
# NET_RAW (e.g. free PaaS hosts). Linux refuses to start a binary whose file
# capability isn't allowed, so this copy keeps TLS-only scanning working there.
# Use it with QS_SCANNER_PATH=/app/scanner-nocap QS_SCANNER_NO_CAPTURE=true.
COPY --from=build /out/scanner /app/scanner-nocap
COPY frontend/ /app/frontend/

# Give ONLY the scanner the raw-socket capability it needs for packet capture.
# The web server itself never holds it. (The container must also be allowed
# NET_RAW: see cap_add in docker-compose.yml.)
RUN setcap cap_net_raw=eip /app/scanner \
 && apt-get purge -y libcap2-bin && apt-get autoremove -y

ENV QS_DB_PATH=/data/quantumsentry.db \
    QS_FRONTEND_DIR=/app/frontend \
    QS_SCANNER_PATH=/app/scanner \
    QS_REQUIRE_JWT_SECRET=true \
    GIN_MODE=release \
    PORT=8080

USER qs
VOLUME ["/data"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -fsS "http://localhost:${PORT}/healthz" || exit 1

CMD ["/app/server"]
