# Running it

Every program and option, with examples, plus the MQTT bridge and Prometheus metrics. Back to the [README](../README.md).

## Build and run

Requires CMake ≥ 3.16, a C++17 compiler and OpenSSL 3 (Debian/Ubuntu: `apt install libssl-dev`; macOS: `brew install openssl@3`, which CMake finds by itself). OpenSSL is only used for TLS; `-DETG_TLS=OFF` builds without it. GoogleTest comes from the system when it's installed (`libgtest-dev`); otherwise CMake fetches it from source.

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

**Secure by default.** Neither program starts without credentials: certificates for TCP ([mutual TLS](SECURITY.md#security-mutual-tls)) or keys for UDP ([authenticated UDP](SECURITY.md#security-authenticated-udp)). Make some, then run a collector and a gateway in two terminals:

```bash
scripts/make_certs.sh certs 1 2      # a CA, a collector certificate, devices 1 and 2
./build/etg-collector --port 9000 --tls-ca certs/ca.crt --tls-cert certs/collector.crt --tls-key certs/collector.key
./build/etg-gateway   --port 9000 --device-id 1 --rate 10000 --duration 10 --stats-interval 1 \
    --tls-ca certs/ca.crt --tls-cert certs/device-1.crt --tls-key certs/device-1.key
```

Either one prints a one-line JSON summary on exit. Without credentials both refuse to start and say what they need. For quick experiments on your own machine, `--insecure` runs them without authentication, and prints a warning that it is doing so. The variations below use it to keep the commands short:

```bash
# Plaintext, for a quick try (both ends need --insecure)
./build/etg-collector --insecure --proto tcp --port 9000
./build/etg-gateway   --insecure --proto tcp --port 9000 --rate 10000 --duration 10 --stats-interval 1

# Python collector (standard library only, no authentication, so --insecure is required)
python3 collector/collector.py --insecure --proto udp --port 9000

# Serve Prometheus metrics, then look at them
./build/etg-collector --insecure --proto tcp --port 9000 --metrics-port 9200
curl -s http://127.0.0.1:9200/metrics | grep etg_device_records_total

# Forward everything the collector accepts to an MQTT broker, then watch it
./build/etg-collector --insecure --proto tcp --port 9000 --mqtt-host 127.0.0.1
mosquitto_sub -t 'etg/#' -v

# UDP with 5% of frames dropped and 5% corrupted; the collector reports both
./build/etg-gateway --insecure --proto udp --port 9000 --rate 20000 --duration 5 --drop-rate 0.05 --corrupt-rate 0.05

# Kill the collector mid-run and restart it: the gateway reconnects with
# backoff and resends whatever the old collector had not acknowledged
# (add --no-ack to see one frame lost per restart instead)
./build/etg-gateway --insecure --proto tcp --port 9000 --rate 5000 --stats-interval 1

# Put a misbehaving network in between: 25 ms each way, connections aborted
# every ~500 ms. Watch reconnects climb while the collector misses nothing.
./build/etg-chaos-proxy --listen-port 9100 --upstream-port 9000 --delay-ms 25 --reset-every-ms 500
./build/etg-gateway --insecure --proto tcp --port 9100 --rate 20000 --stats-interval 1

# 1000 simulated devices from one process, 20 readings/s each, for 10 s
./build/etg-loadgen --insecure --port 9000 --devices 1000 --rate 20 --duration 10
```

## MQTT bridge

The collector can forward every data frame it accepts to an MQTT broker (MQTT 3.1.1), so dashboards and IoT tools such as Node-RED, Home Assistant or a cloud IoT hub can consume the data without knowing this project's wire protocol. It's off unless `--mqtt-host` is given.

- **Topic and format:** one message per frame on `<prefix>/<device_id>/telemetry` (default prefix `etg`), as JSON:
  ```json
  {"device":1,"session":45843,"seq":0,"records":[
    {"sensor":1,"kind":"temperature","ts_us":590513423,"value":28.00891}, ...]}
  ```
  `device`, `session` and `seq` are carried through, so a consumer can spot duplicates the same way the collector does.
- **A slow or dead broker never stalls the collector.** A publisher thread owns the MQTT connection. The collector only formats a message and puts it on a bounded queue (`--mqtt-queue`, default 10,000). When the queue is full, the message is dropped and counted, so a broker problem can never slow the collector, or through it, the gateways' ACKs.
- **Delivery:** `--mqtt-qos 1` (the default) keeps each message in flight until the broker PUBACKs it, and after a reconnect resends anything unacknowledged with the DUP flag. That's the gateway's retransmit window again, one hop further along. `--mqtt-qos 0` is fire-and-forget.
- **No new dependency:** the client is a small MQTT 3.1.1 implementation in `src/mqtt.cpp`: CONNECT, PUBLISH at QoS 0 and 1, SUBSCRIBE (for tests), keepalive and reconnect.

Tested against a real Mosquitto broker (see Testing). It's also checked with the stock `mosquitto_sub` tool, so it works with MQTT software other than this project's own client.

## Monitoring: Prometheus metrics

`--metrics-port 9200` makes the collector serve [Prometheus](https://prometheus.io) metrics at `http://127.0.0.1:9200/metrics`:

| metric | what it shows |
|---|---|
| `etg_collector_records_total`, `_frames_total`, `_bytes_received_total` | Throughput, as counters to take a `rate()` of. |
| `etg_collector_missing_frames_total`, `_duplicate_frames_total`, `_gaps_filled_total` | Sequence gaps (including ones still open), resends and replays caught, and gaps filled by NACKs. |
| `etg_collector_crc_errors_total`, `_header_errors_total` | Damaged or malformed frames. |
| `etg_collector_tls_handshakes_total`, `_tls_handshake_failures_total`, `_identity_violations_total`, `etg_collector_udp_auth_failures_total`, `_udp_unknown_device_total`, `_udp_stale_total` | Security: every refusal, by reason. |
| `etg_collector_sessions`, `_sessions_evicted_total`, `_sessions_resumed_total`, `_sessions_refused_total` | Device sessions tracked now, freed after the idle timeout, back after being freed, and frames dropped at the `--max-sessions` cap. |
| `etg_collector_latency_microseconds` | A histogram from a reading being taken to it arriving (buckets 50 µs to 100 ms), so percentiles can be computed over any window. |
| `etg_device_records_total{device}`, `_frames_total`, `_missing_frames_total`, `_duplicate_frames_total`, `etg_device_last_seen_seconds` | The same, per device. A device's gaps are its own, and the devices add up to the totals. |
| `etg_sensor_value{device,sensor,kind}` | The latest reading of every sensor: temperature, humidity, pressure, acceleration. |
| `etg_mqtt_*` | The MQTT bridge, when one is configured: published, acknowledged, resent, dropped, queued. |

- **It can't slow the collector down.** The server has its own thread and handles one request at a time, dropping a client that doesn't send its request within 2 s. A snapshot briefly holds the collector's lock, so the output is rendered at most once a second and cached in between. Measured on the VM: scraping in a tight loop (about 250 requests a second) costs the collector the same throughput whether it hits `/metrics` or a page that never touches the lock, so what's left is just the scraping client competing for CPU. Before the cache, `/metrics` cost up to 24% of throughput under the same load.
- **It is local by default.** The metrics include device ids and live readings, so the server binds to `127.0.0.1` unless `--metrics-bind` says otherwise, and it has no authentication of its own (see the [threat model](THREAT_MODEL.md#open-gaps)).
- **It allocates nothing in steady state on the collector's side.** Per-device numbers are updated in the loop that already handles each record; table entries are only created when a device or sensor first appears, and sensor ids above 255 aren't tracked, so one device can't grow the table without limit.

The tests check the output against the text format's rules (names, labels, HELP and TYPE for every family, no duplicate series, counters ending in `_total`, cumulative histogram buckets ending in `+Inf` = count), that per-device numbers add up to the totals in a live run, that gaps are charged to the device that had them, and that a silent client can't tie up the server. Each of those was checked by breaking the code on purpose and watching the test fail.
