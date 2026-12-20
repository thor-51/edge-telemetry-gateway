#!/usr/bin/env bash
# Creates a private CA, a collector certificate and device certificates for
# trying mutual TLS. Development only: the CA key sits next to the certs, and
# nothing here is protected by a passphrase.
#
#   scripts/make_certs.sh [OUT_DIR] [DEVICE_ID ...]
#   scripts/make_certs.sh certs 1 2 3
#
# Collector names: 127.0.0.1, ::1 and localhost, plus anything in
# COLLECTOR_SANS (e.g. COLLECTOR_SANS="DNS:collector.example,IP:10.0.0.5").
# Keys are ECDSA P-256. Devices get CN etg-device-<id> and may only act as
# TLS clients; the collector may only act as a TLS server.
set -euo pipefail

out="${1:-certs}"
shift || true
ids=("$@")
[ ${#ids[@]} -eq 0 ] && ids=(1)
days="${DAYS:-365}"

mkdir -p "$out"
cd "$out"
umask 077  # private keys readable by the owner only

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

if [ ! -f ca.key ]; then
  key ca.key
  cat > ca.ext <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
  openssl req -new -key ca.key -subj "/CN=etg fleet CA" -out ca.csr
  openssl x509 -req -in ca.csr -signkey ca.key -days $((days * 10)) -extfile ca.ext -out ca.crt 2>/dev/null
  rm -f ca.csr ca.ext
  echo "created CA          $out/ca.crt"
fi

# issue NAME CN EXTENSIONS
issue() {
  key "$1.key"
  printf '%s\n' "$3" > "$1.ext"
  openssl req -new -key "$1.key" -subj "/CN=$2" -out "$1.csr"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days "$days" \
    -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}

leaf='basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature'

sans="IP:127.0.0.1,IP:::1,DNS:localhost${COLLECTOR_SANS:+,$COLLECTOR_SANS}"
issue collector "etg collector" "$leaf
extendedKeyUsage = serverAuth
subjectAltName = $sans"
echo "created collector   $out/collector.crt ($sans)"

for id in "${ids[@]}"; do
  issue "device-$id" "etg-device-$id" "$leaf
extendedKeyUsage = clientAuth"
  echo "created device $id    $out/device-$id.crt"
done
chmod 644 ./*.crt
