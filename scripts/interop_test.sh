#!/usr/bin/env bash
# Runs the C++ gateway against the Python collector and checks that every
# record arrives (and, with fault injection on, that every corrupt frame is
# caught). Usage: scripts/interop_test.sh [build-dir]
set -euo pipefail

BUILD=${1:-build}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GW="$ROOT/$BUILD/etg-gateway"
PY="$ROOT/collector/collector.py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

field() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"; }

run_case() {
  local name=$1 proto=$2 port=$3 count=$4; shift 4
  python3 "$PY" --proto "$proto" --port "$port" --duration 20 --expect "$count" >"$TMP/col.json" 2>/dev/null &
  local col_pid=$!
  sleep 0.5
  # --duration is a safety net: a hang shows up as a short count, not a CI
  # job that sits until its timeout.
  "$GW" --proto "$proto" --port "$port" --count "$count" --rate 20000 --overflow block \
        --heartbeat-ms 0 --duration 60 "$@" >"$TMP/gw.json" 2>/dev/null
  # If faults dropped records, the collector will not reach --expect; stop it.
  sleep 0.5
  kill -TERM "$col_pid" 2>/dev/null || true
  wait "$col_pid" || true

  local sent corrupt_recs got crc injected
  sent=$(field "$TMP/gw.json" records_sent)
  corrupt_recs=$(field "$TMP/gw.json" injected_corrupt_records)
  injected=$(field "$TMP/gw.json" injected_corruptions)
  got=$(field "$TMP/col.json" records)
  crc=$(field "$TMP/col.json" crc_errors)
  local want=$((sent - corrupt_recs))
  # Over TCP with ACKs, a corrupted *final* frame is resent intact after the
  # ACK timeout, so up to one frame (64 records) more can arrive.
  local max=$want
  if [[ "$proto" == tcp && "$injected" -gt 0 ]]; then max=$((want + 64)); fi
  if [[ "$got" -lt "$want" || "$got" -gt "$max" ]]; then
    echo "FAIL $name: collector got $got records, expected $want..$max"; exit 1
  fi
  if [[ "$proto" == udp && "$crc" -ne "$injected" ]] || [[ "$proto" == tcp && "$crc" -lt "$injected" ]]; then
    echo "FAIL $name: crc_errors=$crc injected=$injected"; exit 1
  fi
  echo "ok   $name: records=$got crc_errors=$crc (injected $injected)"
}

run_case tcp-clean     tcp 19101 20000
run_case udp-clean     udp 19102 20000
run_case tcp-corrupt   tcp 19103 20000 --corrupt-rate 0.05
run_case udp-corrupt   udp 19104 20000 --corrupt-rate 0.05
echo "interop: all cases passed"
