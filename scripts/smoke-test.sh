#!/usr/bin/env bash
# Smoke test for the QuantumSentry Docker image: start a container, wait until
# it reports healthy, then check that login and authorization work.
# Usage: scripts/smoke-test.sh [image]   (default: quantumsentry:latest)
set -euo pipefail

image="${1:-quantumsentry:latest}"
name="qs-smoke-$$"
port=18080
admin_pw="$(openssl rand -hex 16)" # throwaway, lives only in this container

cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

docker run -d --name "$name" -p "127.0.0.1:${port}:8080" \
  --cap-drop ALL --cap-add NET_RAW \
  -e QS_JWT_SECRET="$(openssl rand -hex 32)" \
  -e QS_ADMIN_PASSWORD="$admin_pw" \
  "$image" >/dev/null

echo "Waiting for the container to become healthy..."
for _ in $(seq 1 30); do
  status="$(docker inspect -f '{{.State.Health.Status}}' "$name")"
  [ "$status" = healthy ] && break
  sleep 1
done
if [ "$status" != healthy ]; then
  echo "FAIL: container status is '$status'"
  docker logs "$name"
  exit 1
fi
echo "ok   container is healthy"

base="http://127.0.0.1:${port}"

# check <description> <expected HTTP code> <curl args...>
check() {
  local desc="$1" want="$2"
  shift 2
  local got
  got="$(curl -s -o /dev/null -w '%{http_code}' "$@")"
  if [ "$got" != "$want" ]; then
    echo "FAIL: $desc: got HTTP $got, want $want"
    docker logs "$name"
    exit 1
  fi
  echo "ok   $desc ($got)"
}

check "dashboard is served" 200 "$base/"
check "history needs a token" 401 "$base/history"
check "wrong password is rejected" 401 -X POST "$base/auth/login" \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"wrong"}'

token="$(curl -fsS -X POST "$base/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$admin_pw\"}" |
  sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
[ -n "$token" ] || { echo "FAIL: admin login returned no token"; exit 1; }
echo "ok   admin can log in"

check "admin can read history" 200 -H "Authorization: Bearer $token" "$base/history"
echo "Smoke test passed."
