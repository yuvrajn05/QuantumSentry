#!/usr/bin/env bash
# End-to-end test of the k8s/ manifests on a local kind cluster:
#   1. create a kind cluster and load the image into it
#   2. create the Secret, apply k8s/, wait for the rollout (readiness probe)
#   3. log in and run a real scan through the Service
#   4. delete the pod and check the scan is still there after Kubernetes
#      replaces it (data lives on the PersistentVolumeClaim)
# Usage: scripts/k8s-test.sh [image]   (default: quantumsentry:dev)
# Needs: docker, kind, kubectl, curl, openssl. Run from the repo root.
set -euo pipefail

image="${1:-quantumsentry:dev}"
cluster=qs-test
ns=quantumsentry
port=18090
admin_pw="$(openssl rand -hex 16)" # throwaway, lives only in this cluster
pf_pid=""

cleanup() {
  if [ -n "$pf_pid" ]; then kill "$pf_pid" 2>/dev/null || true; fi
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*"
  kubectl -n "$ns" get all,pvc || true
  kubectl -n "$ns" describe pod -l app=quantumsentry | tail -30 || true
  kubectl -n "$ns" logs deployment/quantumsentry --tail=50 || true
  exit 1
}

# port_forward: reach the Service on localhost:$port (restarted after the pod changes)
port_forward() {
  if [ -n "$pf_pid" ]; then kill "$pf_pid" 2>/dev/null || true; fi
  kubectl -n "$ns" port-forward service/quantumsentry "$port:80" >/dev/null 2>&1 &
  pf_pid=$!
  for _ in $(seq 1 20); do
    curl -fs "http://127.0.0.1:$port/healthz" >/dev/null && return 0
    sleep 1
  done
  fail "port-forward to the Service did not answer"
}

login() {
  curl -fsS -X POST "http://127.0.0.1:$port/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$admin_pw\"}" |
    sed -n 's/.*"token":"\([^"]*\)".*/\1/p'
}

echo "== 1. Cluster"
kind create cluster --name "$cluster" --wait 120s
# The manifests use quantumsentry:dev; kind nodes can't see the host's images.
docker tag "$image" quantumsentry:dev
kind load docker-image quantumsentry:dev --name "$cluster"

echo "== 2. Deploy"
kubectl apply -f k8s/namespace.yaml
kubectl -n "$ns" create secret generic quantumsentry-secrets \
  --from-literal=QS_JWT_SECRET="$(openssl rand -hex 32)" \
  --from-literal=QS_ADMIN_PASSWORD="$admin_pw"
kubectl apply -f k8s/
kubectl -n "$ns" rollout status deployment/quantumsentry --timeout=180s || fail "rollout did not finish"
kubectl -n "$ns" get all,pvc

echo "== 3. Use it through the Service"
port_forward
token="$(login)"
[ -n "$token" ] || fail "admin login returned no token"
echo "ok   admin can log in"
scan="$(curl -fsS -m 60 -H "Authorization: Bearer $token" \
  "http://127.0.0.1:$port/scan?target=example.com:443")" || fail "scan request failed"
echo "$scan" | grep -q '"scan_id"' || fail "scan returned no scan_id: $scan"
echo "ok   scan of example.com:443 succeeded"
# supported_groups is only filled from captured packets, so a non-empty list
# shows the pod's NET_RAW + file-capability setup works.
echo "$scan" | tr -d ' \n' | grep -q '"supported_groups":\["' ||
  fail "packet capture did not work in the pod (scan fell back to TLS-only)"
echo "ok   packet capture works in the pod (supported_groups captured)"

echo "== 4. Delete the pod; data must survive on the volume"
old_pod="$(kubectl -n "$ns" get pod -l app=quantumsentry -o jsonpath='{.items[0].metadata.name}')"
kubectl -n "$ns" delete pod "$old_pod"
kubectl -n "$ns" rollout status deployment/quantumsentry --timeout=180s || fail "no replacement pod"
new_pod="$(kubectl -n "$ns" get pod -l app=quantumsentry -o jsonpath='{.items[0].metadata.name}')"
[ "$new_pod" != "$old_pod" ] || fail "pod was not replaced"
echo "ok   Deployment replaced $old_pod with $new_pod"
port_forward
token="$(login)"
curl -fsS -H "Authorization: Bearer $token" "http://127.0.0.1:$port/history" | grep -q 'example.com:443' ||
  fail "scan history was lost when the pod was replaced"
echo "ok   scan history survived the pod restart"

echo "== Final state"
kubectl -n "$ns" get all,pvc
kubectl -n "$ns" describe pod -l app=quantumsentry | tail -20
echo "Kubernetes test passed."
