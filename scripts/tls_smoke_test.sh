#!/usr/bin/env bash
# Mutual TLS through the real programs and the certificate script:
#   1. a device with its own certificate delivers every record;
#   2. a gateway started with another device's certificate refuses to start;
#   3. a gateway with no certificate is refused by the collector.
#
#   scripts/tls_smoke_test.sh [BUILD_DIR]
set -euo pipefail

build="${1:-build}"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
port=$((20000 + RANDOM % 10000))

scripts/make_certs.sh "$dir/certs" 1 2 > /dev/null
c="$dir/certs"
tls_collector=(--tls-ca "$c/ca.crt" --tls-cert "$c/collector.crt" --tls-key "$c/collector.key")

echo "1. device 1 with its certificate"
"$build/etg-collector" --port "$port" --expect 20000 --duration 20 "${tls_collector[@]}" > "$dir/col.json" &
col=$!
sleep 0.3
"$build/etg-gateway" --port "$port" --device-id 1 --count 20000 --rate 0 --overflow block \
  --tls-ca "$c/ca.crt" --tls-cert "$c/device-1.crt" --tls-key "$c/device-1.key" > "$dir/gw.json"
wait "$col"
python3 - "$dir/col.json" <<'EOF'
import json, sys
c = json.loads(open(sys.argv[1]).readline())
assert c["tls"] and c["tls_handshakes"] == 1, c
assert c["records"] == 20000 and c["missing_frames"] == 0, c
print(f"   ok: {c['records']} records over TLS, {c['tls_handshakes']} handshake")
EOF

echo "2. device 1 using device 2's certificate"
if "$build/etg-gateway" --port "$port" --device-id 1 --count 10 \
    --tls-ca "$c/ca.crt" --tls-cert "$c/device-2.crt" --tls-key "$c/device-2.key" 2> "$dir/err.txt"; then
  echo "   FAIL: gateway started with another device's certificate"; exit 1
fi
grep -q "certificate is for device 2" "$dir/err.txt"
echo "   ok: $(cat "$dir/err.txt")"

echo "3. plaintext gateway against the TLS collector"
"$build/etg-collector" --port "$port" --duration 2 "${tls_collector[@]}" > "$dir/col2.json" 2> /dev/null &
col=$!
sleep 0.3
"$build/etg-gateway" --port "$port" --count 1000 --duration 1 > /dev/null 2>&1 || true
wait "$col"
python3 - "$dir/col2.json" <<'EOF'
import json, sys
c = json.loads(open(sys.argv[1]).readline())
assert c["records"] == 0 and c["tls_handshake_failures"] >= 1, c
print(f"   ok: refused ({c['tls_handshake_failures']} failed handshakes, 0 records)")
EOF
echo "TLS smoke test passed"
