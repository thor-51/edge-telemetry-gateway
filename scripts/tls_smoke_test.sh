#!/usr/bin/env bash
# Security features through the real programs and the key scripts:
#   1. a device with its own certificate delivers every record over TLS;
#   2. a gateway started with another device's certificate refuses to start;
#   3. a gateway with no certificate is refused by the collector;
#   4. authenticated UDP: a device with its key delivers, one without is refused;
#   5. a key file that other users can read is refused;
#   6. without credentials, every program refuses to start unless --insecure.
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
"$build/etg-gateway" --insecure --port "$port" --count 1000 --duration 1 > /dev/null 2>&1 || true
wait "$col"
python3 - "$dir/col2.json" <<'EOF'
import json, sys
c = json.loads(open(sys.argv[1]).readline())
assert c["records"] == 0 and c["tls_handshake_failures"] >= 1, c
print(f"   ok: refused ({c['tls_handshake_failures']} failed handshakes, 0 records)")
EOF

echo "4. authenticated UDP"
scripts/make_udp_keys.sh "$dir/keys" 1 > /dev/null
k="$dir/keys"
"$build/etg-collector" --proto udp --port "$port" --duration 3 --udp-keys "$k/udp-keys" \
  > "$dir/col3.json" 2> /dev/null &
col=$!
sleep 0.3
"$build/etg-gateway" --proto udp --port "$port" --device-id 1 --rate 10000 --duration 1 \
  --udp-key "$k/device-1.udpkey" > "$dir/gw3.json" 2> /dev/null
"$build/etg-gateway" --insecure --proto udp --port "$port" --device-id 1 --rate 10000 --duration 0.5 \
  > /dev/null 2>&1
wait "$col"
python3 - "$dir/col3.json" "$dir/gw3.json" <<'EOF'
import json, sys
c = json.loads(open(sys.argv[1]).readline())
g = json.loads(open(sys.argv[2]).read().strip().splitlines()[-1])
assert c["udp_auth"] and g["udp_auth"], (c, g)
assert c["records"] == g["records_sent"] > 0, (c["records"], g["records_sent"])
rejected = c["udp_auth_failures"] + c["header_errors"]
assert rejected > 0, c
print(f"   ok: {c['records']} signed records accepted, {rejected} unsigned datagrams rejected")
EOF

echo "5. a key file other users can read"
chmod 644 "$k/device-1.udpkey"
if "$build/etg-gateway" --proto udp --port "$port" --device-id 1 --count 10 \
    --udp-key "$k/device-1.udpkey" 2> "$dir/err2.txt"; then
  echo "   FAIL: gateway accepted a world-readable key"; exit 1
fi
grep -q "chmod 600" "$dir/err2.txt"
echo "   ok: $(cat "$dir/err2.txt")"

echo "6. no credentials and no --insecure"
refuses() {
  local status=0
  timeout 10 "$@" > /dev/null 2> "$dir/err3.txt" || status=$?
  if [ "$status" -ne 2 ] || ! grep -q "refusing" "$dir/err3.txt"; then
    echo "   FAIL: '$*' exited $status instead of refusing:"; cat "$dir/err3.txt"; exit 1
  fi
  echo "   ok: refused: $(basename "$1") ${*:2}"
}
refuses "$build/etg-gateway" --proto tcp --port "$port" --count 10
refuses "$build/etg-gateway" --proto udp --port "$port" --count 10
refuses "$build/etg-collector" --proto tcp --port "$port" --duration 1
refuses "$build/etg-collector" --proto udp --port "$port" --duration 1
refuses python3 collector/collector.py --port "$port" --duration 1
echo "security smoke test passed"
