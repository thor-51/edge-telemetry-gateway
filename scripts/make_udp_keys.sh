#!/usr/bin/env bash
# Creates random 256-bit keys for authenticated UDP.
#
#   scripts/make_udp_keys.sh [OUT_DIR] [DEVICE_ID ...]
#   scripts/make_udp_keys.sh keys 1 2 3
#
# Writes OUT_DIR/udp-keys (every device: give it to the collector) and
# OUT_DIR/device-<id>.udpkey (one device: give it to that gateway only).
# All files are chmod 600; the programs refuse keys others can read.
set -euo pipefail

out="${1:-keys}"
shift || true
ids=("$@")
[ ${#ids[@]} -eq 0 ] && ids=(1)

mkdir -p "$out"
umask 077
fleet="$out/udp-keys"
[ -f "$fleet" ] || echo "# device id, then a 256-bit key in hex" > "$fleet"

for id in "${ids[@]}"; do
  if grep -q "^$id " "$fleet"; then
    echo "device $id already has a key in $fleet" >&2
    exit 1
  fi
  key="$(openssl rand -hex 32)"
  echo "$id $key" >> "$fleet"
  echo "$id $key" > "$out/device-$id.udpkey"
  echo "created key for device $id: $out/device-$id.udpkey"
done
chmod 600 "$fleet" "$out"/*.udpkey
echo "collector key file: $fleet"
