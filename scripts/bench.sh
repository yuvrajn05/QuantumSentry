#!/usr/bin/env bash
# Times bulk scans through the QuantumSentry API.
#
# Usage: QS_USER=admin QS_PASSWORD=... scripts/bench.sh <base-url> <targets-file> [runs]
#   Without QS_USER it asks for a guest session (servers with QS_DEMO_SESSIONS=true).
#   targets-file: one host:port per line (max 20, the bulk-scan limit)
#   runs:         how many times to repeat the bulk scan (default 5)
#
# Each run is one POST /scan/bulk with every target. The wall time includes
# the HTTP round trip to the server. Prints each run, then min/median/max.
set -euo pipefail

base="${1:?base URL}"
targets_file="${2:?targets file}"
runs="${3:-5}"

targets_json="$(grep -v '^\s*$' "$targets_file" | sed 's/.*/"&"/' | paste -sd, -)"
count="$(grep -cv '^\s*$' "$targets_file")"
body="{\"targets\":[${targets_json}]}"

if [ -n "${QS_USER:-}" ]; then
  login="$(curl -fsS -X POST "$base/auth/login" -H 'Content-Type: application/json' \
    -d "{\"username\":\"$QS_USER\",\"password\":\"${QS_PASSWORD:?set QS_PASSWORD}\"}")"
else
  login="$(curl -fsS -X POST "$base/auth/demo")"
fi
token="$(printf '%s' "$login" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
[ -n "$token" ] || { echo "login failed" >&2; exit 1; }

echo "Bulk scan of $count targets, $runs runs, against $base"
times=()
for i in $(seq 1 "$runs"); do
  out="$(curl -sS -o /dev/stdout -w '\n%{http_code} %{time_total}' -X POST "$base/scan/bulk" \
    -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d "$body")"
  read -r code secs <<<"$(tail -n1 <<<"$out")"
  if [ "$code" != 200 ]; then
    echo "run $i: HTTP $code: $(head -n1 <<<"$out")" >&2
    exit 1
  fi
  ok="$(head -n -1 <<<"$out" | grep -o '"status":"ok"' | wc -l)"
  printf 'run %d: %6.2f s  (%d/%d ok)\n' "$i" "$secs" "$ok" "$count"
  times+=("$secs")
  [ -n "${BENCH_PAUSE:-}" ] && [ "$i" -lt "$runs" ] && sleep "$BENCH_PAUSE"
done

printf '%s\n' "${times[@]}" | sort -n | awk '
  { t[NR] = $1 }
  END {
    med = (NR % 2) ? t[(NR + 1) / 2] : (t[NR / 2] + t[NR / 2 + 1]) / 2
    printf "min %.2f s   median %.2f s   max %.2f s\n", t[1], med, t[NR]
  }'
