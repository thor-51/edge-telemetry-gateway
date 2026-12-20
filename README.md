# Edge Telemetry Gateway

[![CI](https://github.com/thor-51/edge-telemetry-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/thor-51/edge-telemetry-gateway/actions/workflows/ci.yml)

A small C++17 daemon for an edge device. It samples simulated sensors, buffers readings in a lock-free ring buffer, packs them into a compact binary protocol with sequence numbers and a CRC-32, and ships them over TCP or UDP to a cloud-side collector. The collector exists in C++ and in Python.

The TCP link can run over **mutual TLS 1.3**: every device proves who it is with its own certificate, and the collector only accepts data a device sends as itself ([details](#security-mutual-tls)). On UDP, every datagram can carry an **HMAC-SHA256 tag** with a key per device, and recorded datagrams can't be replayed ([details](#security-authenticated-udp)). The [threat model](docs/THREAT_MODEL.md) lists each attack, what stops it, the test that proves it, and the gaps that are still open.

It is written the way embedded code is: fixed-size buffers, no heap allocation on the hot path (a test checks this), RAII ownership of every resource, and explicit byte-level serialization. It builds and passes its tests on x86-64 and on aarch64 under QEMU.

## Try it: the whole system in Docker

```bash
docker compose up -d --build        # builds the image, creates certificates, starts 11 containers
python3 scripts/demo_check.py       # checks it end to end (about a minute after starting)
```

Then open **http://localhost:3000** for the live dashboard (no login needed to view):

![The Grafana dashboard: 6,998 readings per second from three devices, none lost, latency percentiles, and over a thousand connection attempts by the two attackers refused](docs/images/dashboard.png)

What runs:

- **Three devices** send readings to the collector over **mutual TLS 1.3**. Device 3 goes through the chaos proxy, a flaky network that adds 20 ms each way and cuts the connection every few seconds: it reconnects, resends what wasn't acknowledged, and **nothing is lost**.
- **Two attackers** keep trying to get in: one without TLS, one with a certificate from a CA the collector doesn't trust. Every attempt is refused, and both back off between attempts.
- The collector forwards readings to a **Mosquitto** broker and serves **Prometheus** metrics, and **Grafana** shows throughput per device, latency percentiles, live temperature and humidity, resends after reconnects, and refused connections.

`scripts/demo_check.py` goes through Prometheus and Grafana's APIs. It checks that the three devices deliver with nothing lost, that device 3 reconnects, that both attackers are refused, that readings reach MQTT, and that every query on the dashboard returns data. CI runs the same demo and the same check on every pull request. Ports are published on 127.0.0.1 only. `docker compose down -v` stops everything and deletes the certificates.

## Architecture

```mermaid
flowchart LR
    subgraph EDGE["Edge device: etg-gateway"]
        S["SensorBank<br/>temp, humidity, pressure, accel"] --> P["Producer thread<br/>paced to --rate"]
        P -->|"try_push (drop or block when full)"| R[("SpscRingBuffer<br/>8192 x 16 B, lock-free")]
        R -->|"pop_bulk up to 64"| T["Sender thread<br/>batch, encode, CRC-32"]
        T --> X["Transport<br/>TCP: reconnect + backoff<br/>UDP: fire and forget"]
    end
    X -->|"frames over TCP or UDP"| C
    subgraph CLOUD["Cloud side"]
        C["etg-collector (C++)<br/>or collector.py"] --> V["Validate CRC, resync stream,<br/>dedupe and gap-check by seq,<br/>latency histogram"]
    end
```

**Threads and ownership.** The producer is the only writer of the ring's head and the sender is the only writer of its tail. Each index sits on its own 64-byte cache line, next to that side's cached copy of the other index, so the threads don't false-share. They synchronize with one acquire/release pair per operation and no locks. When the sender has nothing to do it sleeps in `poll()` until there's a reason to wake (see [CPU cost](#cpu-cost-sleep-until-there-is-work)) instead of polling the ring. All of the sender's working memory (the batch and the frame buffer) is fixed-size `std::array` on its own stack.

**Backpressure.** If the link is slow or down, the sender stops draining and the ring fills. The producer then applies `--overflow`: `drop` keeps sampling and counts what was lost, and `block` slows sampling to the link's pace. Both cases are tested with the link down.

**Reliability.** TCP alone doesn't guarantee delivery to the application: when a collector dies, data already accepted by the kernel on either side is lost. So the collector sends back cumulative **ACKs**: small frames saying "I have everything before seq N". The gateway keeps every sent frame in a **retransmit window** until it is acknowledged. The window is 64 frames (about 66 KiB) by default, settable with `--window-frames` up to 4,096. Its memory is allocated once at startup and never on the send path.

- **Reconnects.** When the connection breaks, the gateway reconnects with exponential backoff and ±20% jitter (100 ms up to 5 s), then resends everything still unacknowledged, in order. Only an ACK resets the backoff: a send that succeeds has only reached the local socket buffer. Before this was fixed, a peer that accepted connections and then hung up (a TLS collector seeing plaintext, say) got 111 reconnects in 2 s instead of about 13; a test now holds it to the schedule.
- **Duplicates.** The collector drops duplicates by `(device_id, session_id, seq)`.
- **Corrupt frames.** A frame rejected by the CRC shows up as a sequence gap when the next frame arrives. The collector keeps its cumulative ACK at the gap and sends a **NACK** for that sequence number, and the gateway resends just that frame from its window. Frames after the gap are processed immediately. If more than 256 frames pile up past an unfilled gap, for example with a gateway running `--no-ack`, the collector gives up on it, so its memory stays bounded.
- **Backpressure.** A full window pauses sending, and the pressure reaches the ring buffer and the overflow policy.
- **Stuck collectors.** If a collector stays connected but stops acknowledging for 2 s, the gateway treats the link as dead, reconnects and resends.
- **Graceful close.** The gateway half-closes and drains the socket before closing it. Otherwise unread ACKs would make the kernel send a RST, and a RST makes the collector discard data it has received but not yet read.
- **UDP.** Nothing is retried, and the collector reports losses as sequence gaps.

Each gateway start picks a random `session_id`, so a restarted gateway (seq back to 0) isn't mistaken for a run of duplicates.

## Wire protocol

All fields are little-endian and written byte by byte. There is no struct casting, so the format doesn't depend on host endianness or padding. Each frame is a 16-byte header, then N 16-byte records (N ≤ 64), then a 4-byte CRC-32 (IEEE, the same as `zlib.crc32`) over the header and payload. Maximum frame size is 1044 bytes, which fits in a single Ethernet MTU.

| offset | size | header field | | offset | size | record field |
|---|---|---|---|---|---|---|
| 0 | 2 | magic `0x4754` | | 0 | 8 | timestamp_us |
| 2 | 1 | version = 1 | | 8 | 4 | value (float32) |
| 3 | 1 | type (1 data, 2 heartbeat, 3 ack, 4 nack) | | 12 | 2 | sensor_id |
| 4 | 2 | device_id | | 14 | 1 | kind |
| 6 | 2 | session_id | | 15 | 1 | reserved |
| 8 | 4 | seq (ACK: next seq expected; NACK: seq to resend) | | | | |
| 12 | 2 | record_count | | | | |
| 14 | 2 | payload_len (= count × 16) | | | | |

The TCP collector uses a streaming decoder with a fixed 4 KiB buffer. It reassembles frames that arrive split across reads or packed together in one read. On a bad CRC or a bad header it drops one byte and scans for the next magic, so one corrupt frame never loses the frames after it.

## Build and run

Requires CMake ≥ 3.16, a C++17 compiler and OpenSSL 3 (Debian/Ubuntu: `apt install libssl-dev`; macOS: `brew install openssl@3`, which CMake finds by itself). OpenSSL is only used for TLS; `-DETG_TLS=OFF` builds without it. GoogleTest comes from the system when it's installed (`libgtest-dev`); otherwise CMake fetches it from source.

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

**Secure by default.** Neither program starts without credentials: certificates for TCP ([mutual TLS](#security-mutual-tls)) or keys for UDP ([authenticated UDP](#security-authenticated-udp)). Make some, then run a collector and a gateway in two terminals:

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

### Fuzzing

Needs Clang with libFuzzer (Linux: `apt-get install clang libclang-rt-18-dev`; Apple's Clang doesn't include libFuzzer, so on macOS use Homebrew's `llvm`):

```bash
CXX=clang++ cmake -S . -B build-fuzz -DETG_FUZZ=ON -DETG_BUILD_TESTS=OFF
cmake --build build-fuzz
python3 fuzz/make_corpus.py corpus
./build-fuzz/fuzz_mqtt corpus/mqtt -max_total_time=300    # also fuzz_frame, fuzz_stream, fuzz_udp_auth
```

### Sanitizers, valgrind, ARM

```bash
cmake -S . -B build-asan -DETG_SANITIZER=address   # ASan + UBSan
cmake -S . -B build-tsan -DETG_SANITIZER=thread    # ThreadSanitizer
valgrind --leak-check=full ./build/etg_tests

# aarch64 cross-build; ctest runs the binaries through qemu-aarch64
sudo apt-get install g++-aarch64-linux-gnu qemu-user
cmake -S . -B build-arm64 -DCMAKE_TOOLCHAIN_FILE=cmake/aarch64-linux-gnu.cmake
cmake --build build-arm64 && ctest --test-dir build-arm64
```

## Security: mutual TLS

Without TLS, anyone on the network path can read the telemetry, and anyone who can reach the collector can send frames claiming to be any device. With `--tls-*` flags on both ends, the TCP link runs over TLS 1.3 (OpenSSL 3, nothing older allowed), and **both sides authenticate**:

- **The collector only accepts devices with a certificate from the fleet CA.** The certificate's common name says which device it is: `etg-device-<id>`.
- **A device can only send data as itself.** The collector reads the device id from the certificate, and if a frame claims a different `device_id`, it closes the connection and counts an identity violation. Without this check, one stolen device key would let an attacker write data for the whole fleet.
- **The gateway only talks to the real collector.** It checks the collector's certificate against the same CA and against the address it dialled (IP or DNS name).
- **Certificates are limited to their role.** Device certificates are valid only for TLS clients and the collector's only for TLS servers, so a stolen device key can't be used to run a fake collector.
- **The gateway checks its own certificate at startup.** If `--device-id` doesn't match the certificate, it refuses to start, rather than being rejected on every connection.
- **TLS 1.3 only, and private keys stay private.** A client limited to TLS 1.2 is refused, and both programs refuse a private key file that other users can read, as they do for UDP keys.

`scripts/make_certs.sh` creates a CA, a collector certificate and device certificates (ECDSA P-256) for trying it out.

**What's tested.** Each of these is a test that runs on every PR:

| attempt | result |
|---|---|
| device certificate from another CA | collector refuses the handshake (`certificate verify failed`) |
| expired device certificate | refused (`certificate has expired`) |
| client with no certificate | refused by the handshake itself (`peer did not return a certificate`) |
| valid certificate without a device id in its CN | refused after the handshake |
| device 7's certificate, frames claiming device 3 | connection closed, 0 records accepted, identity violation counted |
| plaintext gateway → TLS collector | refused, 0 bytes reach the frame decoder |
| collector certificate from another CA | gateway refuses, sends nothing |
| collector certificate for another address | gateway refuses (`IP address mismatch`) |
| device certificate used as a collector | gateway refuses (`unsuitable certificate purpose`) |

The four checks that matter most (client certificate required, device identity, server name, CN format) were each removed in turn to confirm that their test then fails. One of these runs showed a second layer at work: with "client certificate required" switched off, the collector still refused a client without one, because no certificate means no device id. The test now checks that the handshake itself is what refuses it.

**The guarantees still hold with TLS on.** With TLS on, 50,000 of 50,000 records arrive exactly once. Corrupted frames are recovered by NACK as before. A collector restart loses nothing (the reconnect does a full new handshake). With connections aborted every ~200 ms by the chaos proxy, often in the middle of a TLS record, **100,000 of 100,000 records arrive exactly once.**

**Design notes.**
- **One slow client can't hold up the collector.** Its handshakes run non-blocking inside the same poll loop as everything else, with a timeout (`--tls-handshake-timeout-ms`, default 5 s). A test opens three connections that never speak: a real gateway still delivers 20,000 records in the meantime, and the three are dropped when the timeout passes.
- **No SIGPIPE.** OpenSSL's socket layer writes with `write()`, which on Linux kills the process with SIGPIPE if the peer has reset the connection. Both sides use a small custom BIO that calls `send(MSG_NOSIGNAL)` instead, the same as the plaintext path, so the library doesn't have to change the process's signal handling.
- **ACKs over TLS go through a small queue.** A non-blocking TLS write that can't finish must be retried with exactly the same bytes, so the collector can't drop an ACK halfway through as it can with plaintext. It queues control frames per connection (up to 64 KiB) and drops only whole ones when the queue is full. ACKs are cumulative, so the next one covers anything dropped.

**What it costs.** Measured with `python3 bench/run_tls.py` on the Linux VM, median of 3 runs of 4 s each ([raw numbers](bench/results-tls-linux-x86_64.json)):

| rate (records/s) | throughput, plain / TLS | gateway CPU (% of a core), plain / TLS | latency p50 (µs), plain / TLS | p99 (µs), plain / TLS |
|---|---|---|---|---|
| unthrottled | 7,164,107 / **5,293,949** | 145.3 / 148.8 | 1,167 / 1,659 | 1,547 / 2,210 |
| 1,000 | 1,000 / 1,000 | 4.2 / 5.8 | 1,143 / 1,177 | 2,232 / 2,314 |
| 10,000 | 9,996 / 9,997 | 16.5 / 17.3 | 1,120 / 1,125 | 2,137 / 2,150 |
| 100,000 | 99,959 / 98,917 | 34.9 / 38.0 | 400 / 435 | 760 / 793 |
| 1,000,000 | 999,537 / 989,454 | 46.9 / 53.7 | 122 / 148 | 258 / 261 |

- **Unthrottled, TLS costs 26% of the throughput.** The gateway is CPU-bound there, so the cost of encryption shows directly: about 203 → 281 ns of CPU per record.
- **At fixed rates, it costs little.** CPU goes up by 1–7 points of a core, and median latency by at most 35 µs.
- **A handshake takes 1.87 ms** (median of 30; max 2.13 ms). It happens on every reconnect, because session resumption isn't implemented yet.
- **Memory:** the gateway's anonymous memory goes from 0.88 to 1.38 MiB. Peak RSS goes from 6.1 to 9.7 MiB, mostly OpenSSL's shared libraries being mapped in.

**Heap allocations: what the test found.** The no-allocation test was extended to TLS, counting OpenSSL's allocations through its allocator hooks (`CRYPTO_set_mem_functions`) as well as `operator new`. The result: **0 `operator new` calls** in the gateway and collector, but OpenSSL itself makes exactly **4.00 allocations per TLS record**, all 40 bytes. They come from the `WPACKET` helpers in `crypto/packet.c` (OpenSSL 3.0.13), two when the record is written and two when it is read, each freed straight away. Turning off buffer release (`SSL_MODE_RELEASE_BUFFERS`) changes nothing, so they're built into how OpenSSL 3.0 assembles records. So the claim is now precise: **plaintext has zero allocations in steady state; with TLS our code still has none, and OpenSSL has a small, fixed number per record.** The test pins that down (at most 8 per record, at most 64 bytes each), so growth in either would fail it. Removing them entirely would mean giving OpenSSL a fixed-pool allocator, which is a possible next step.

## Security: authenticated UDP

TLS needs a connection, so it can't protect UDP. Without something else, anyone who can reach the collector's UDP port can send frames as any device, change a frame on its way, or record real frames and send them again later. With `--udp-key` on the gateway and `--udp-keys` on the collector, every datagram carries a 24-byte trailer:

```
[ frame: header | records | CRC ][ timestamp: 8 bytes ][ tag: 16 bytes ]
tag = HMAC-SHA256(device key, "etg-udp-v1" | frame | timestamp), first 16 bytes
```

- **One key per device.** The collector looks up the key by the frame's `device_id`. Because the device id is covered by the tag, a device can only send as itself: a frame claiming another device's id fails verification, the same guarantee as certificates give on TCP.
- **Everything is covered.** Change any bit of the header, records, CRC, timestamp or tag and the datagram is dropped. The tag is checked before anything in the datagram is trusted, and the comparison runs in constant time (`CRYPTO_memcmp`).
- **Replays are refused.** While the collector runs, its per-session sequence tracking already drops any frame it has accepted, so a replayed frame counts as a duplicate and adds no data. A collector restart forgets that state, so the timestamp covers that case: frames older than 30 s, from before the collector started, or more than 5 s in the future are rejected (`--udp-max-age-ms`, `--udp-max-skew-ms`). This needs the devices' clocks within those 5 s of the collector's, for example through NTP.
- **Not encrypted.** The data is still readable on the wire; it just can't be forged, changed or replayed. TCP with TLS is the option when the readings themselves are sensitive.
- **Keys are files, treated like SSH keys.** `scripts/make_udp_keys.sh keys 1 2` writes a fleet file for the collector and one file per device. Both programs refuse a key file that other users can read.

```bash
scripts/make_udp_keys.sh keys 1 2
./build/etg-collector --proto udp --port 9000 --udp-keys keys/udp-keys
./build/etg-gateway   --proto udp --port 9000 --device-id 1 --udp-key keys/device-1.udpkey --rate 10000
```

**Why HMAC through OpenSSL, not something hand-made.** I measured first. OpenSSL 3.0's `EVP_MAC` makes 2 small allocations per message even with a reused, pre-keyed context. Building HMAC from SHA-256 contexts by hand allocates just as much, and the only allocation-free route is OpenSSL's deprecated low-level `SHA256_*` functions. New security code on a deprecated API is the worse trade, so it uses `EVP_MAC`, and the no-allocation test pins the cost: **0 `operator new` calls in steady state, and exactly 4.00 OpenSSL allocations per frame** (2 to sign, 2 to verify, at most 112 bytes).

**What's tested.** A tag computed independently with OpenSSL's one-shot HMAC must match the trailer byte for byte, so the format can't drift. **Every one of the ~8,500 single-bit flips** of a full datagram is rejected, as is every truncation. A device signing as another, a datagram relabelled in transit, unknown devices and short unsigned frames are all refused, and the time window is checked at its exact boundaries. Through the real gateway and collector, the tests cover:

| attempt | result |
|---|---|
| gateway with no key, or device 1 using device 2's key | 0 records accepted |
| device the collector has no key for | 0 records, counted as unknown device |
| recorded datagrams sent again to the same collector | every replay counted as a duplicate, records unchanged |
| recorded datagrams sent to a restarted collector | all rejected as stale, 0 records |
| a reading changed in transit, CRC recomputed to match | all rejected by the tag; the CRC never saw an error |
| 5% of datagrams damaged in transit | each caught by the tag, the rest delivered |

Eight protections were each removed in turn (the tag comparison, the timestamp's coverage, each of the three time rules, the label, the key-file permission check, and verification in the collector) to confirm that a test then fails.

Two of these tests were flaky at first, and both turned out to be wrong expectations in the tests, not bugs. A plaintext frame with a single record is 36 bytes, shorter than any signed datagram (40 bytes), so it's rejected as *malformed* before a tag is even looked for. That only happens when the flush timer sends a tiny frame, which a slow collector under ASan makes likelier. And when the very last frame is the damaged one, no later frame reveals its sequence gap. The tests now allow for both, with the reasons written next to them.

**Fuzzing.** `fuzz_udp_auth` verifies arbitrary datagrams, starting from seeds that `fuzz/make_corpus.py` signs with the same key and clock, so the fuzzer explores what happens after a tag matches. It also seals arbitrary bytes, then damages or truncates them, and requires that they never verify. Its first finding was a bug in the harness itself: cutting off a *whole* trailer can leave a valid datagram if the input was already one, which is correct behaviour. After that fix: **51 million inputs in 5 minutes, no failures.**

**What it costs.** Measured with `python3 bench/run_udp_auth.py`, median of 3 runs of 4 s each ([raw numbers](bench/results-udp-auth-linux-x86_64.json)):

| rate (records/s) | gateway CPU (% of a core), plain / HMAC | accepted | rejected |
|---|---|---|---|
| 10,000 | 17.5 / 18.1 | 100% | 0 |
| 100,000 | 35.4 / 36.9 | 100% | 0 |
| 1,000,000 | 49.1 / 50.1 | 100% | 0 |
| unthrottled | 8.25M / **6.90M** records/s | 100% | 0 |

- **At fixed rates, authentication costs 1–1.5 points of a core.**
- **Unthrottled, it costs 16–22% of throughput** (two separate sweeps on the VM). The gateway's sender thread is the bottleneck there, and signing adds about 2 µs per frame, around 30 ns per record.
- **Each datagram is 24 bytes larger**: 1,068 instead of 1,044 bytes for a full frame, 2.3%.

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
- **It is local by default.** The metrics include device ids and live readings, so the server binds to `127.0.0.1` unless `--metrics-bind` says otherwise, and it has no authentication of its own (see the [threat model](docs/THREAT_MODEL.md#open-gaps)).
- **It allocates nothing in steady state on the collector's side.** Per-device numbers are updated in the loop that already handles each record; table entries are only created when a device or sensor first appears, and sensor ids above 255 aren't tracked, so one device can't grow the table without limit.

The tests check the output against the text format's rules (names, labels, HELP and TYPE for every family, no duplicate series, counters ending in `_total`, cumulative histogram buckets ending in `+Inf` = count), that per-device numbers add up to the totals in a live run, that gaps are charged to the device that had them, and that a silent client can't tie up the server. Each of those was checked by breaking the code on purpose and watching the test fail.

## Testing

There are 165 GoogleTest cases in two binaries, plus a cross-language interop script and a security smoke test that runs the real programs with TLS and with UDP authentication.

| area | what is checked |
|---|---|
| Ring buffer | FIFO order, full/empty edges, wrap-around, bulk pop across the wrap. Two threads move 200k items and every item must arrive exactly once, in order. The same tests run against the lock-free and mutex versions (typed tests). |
| CRC-32 | Standard check values, incremental equals one-shot, every single-bit flip detected. |
| Protocol | Round trip for every batch size from 0 to 64 (floats bit-exact); every truncation reports `NeedMore`; **all 288 single-bit flips of a frame are rejected**; each header error is distinguished. |
| Stream decoder | Correct frames for read sizes from 1 byte to 100 KB; skips leading garbage; resyncs after a corrupt frame; 200 KB of random noise (with planted magic bytes) yields zero false frames; a fake header at the end of the stream can't hide the real frames behind it. |
| Retransmit window | Cumulative ACKs release older frames, stale and duplicate ACKs release nothing, slots are reused across wrap-around, and sequence numbers compare correctly across the 32-bit wrap. |
| End to end | Real gateway and collector over loopback. TCP delivers 50,000 of 50,000 records exactly once. Injected UDP drops show up as sequence gaps. Injected corruption is caught by the CRC (UDP: exact count). **Over TCP, corrupted frames are recovered by NACK: 20,000 of 20,000 records with 5% of frames corrupted** (29 corrupted, 29 resent), while `--no-ack` keeps skipping and counting them. The gateway reconnects when the collector starts late. **A collector restart mid-stream loses no records.** Against a server that reads but never ACKs, the window fills at 64 frames, the ACK timeout fires, and the gateway reconnects and resends the window. With the link down, the gateway drops or blocks as configured. |
| No allocation | Replaces global `operator new` with a counting version and asserts **zero heap allocations** during ring operations, encode/decode, and 500 ms of the full running pipeline (producer, sender, UDP and collector threads). With TLS, OpenSSL's allocations are counted too: zero `operator new`, and OpenSSL's per-record allocations are bounded ([details](#security-mutual-tls)). |
| TLS | Delivery with TLS on: exactly once, NACK recovery, collector restart, and connections aborted mid-record by the chaos proxy. Refusals: wrong CA, expired, no certificate, no device id, a device posing as another, a TLS 1.2 client, plaintext against TLS and back, an impostor collector, wrong server name, a device certificate used as a server, and a private key others can read. Idle connections can't block real ones. The test PKI is built in memory with OpenSSL's API, so each test gets exactly the certificate it needs. `scripts/tls_smoke_test.sh` checks the certificate script and the command-line flags. |
| Chaos | Gateway and collector with `etg-chaos-proxy` between them. With no faults, the proxy is transparent. **Connections aborted every ~200 ms at 50k records/s: with ACKs, 100,000 of 100,000 records arrive exactly once** (9 resets, 9 frames resent). Without ACKs, the same run loses 576 records, one frame in flight per reset. UDP datagrams dropped on the path show up as collector sequence gaps one for one. **Resets and 3% corruption together: 100,000 of 100,000 records exactly once** (9 resets, 51 frames resent by NACK, 18 by the window). With 25 ms each way, throughput stays under one window per round trip. |
| Interop | `scripts/interop_test.sh` runs the C++ gateway against the Python collector, which was written separately from the spec, including its ACKs and NACKs. Over TCP with 5% corruption, **every record must arrive** (for example, 23 frames corrupted, 23 NACKed by Python and resent by C++, 20,000 of 20,000). Over UDP, the CRC must catch every corrupted frame. |
| MQTT | **Codec:** exact bytes against the MQTT 3.1.1 spec, including every remaining-length boundary in the spec's table. **Client, against a real Mosquitto:** 200 QoS 0 messages arrive in order, and 50 QoS 1 publishes are each PUBACKed. For keepalive, of two idle clients the broker drops the silent one and keeps the pinging one; removing the ping makes this test fail. **Bridge:** 20,000 of 20,000 records reach a subscriber. With the broker dead, the collector still gets every record at full speed while the bridge queues up to its limit and counts the rest. With the broker starting late, everything queued is delivered. With the broker killed and restarted mid-stream, every message is PUBACKed (8 in-flight messages resent). These tests skip themselves when Mosquitto isn't installed, and CI fails if they skip. |
| Authenticated UDP | The tag format checked against an independent HMAC computation, every single-bit flip and truncation rejected, devices limited to their own key, the time window at its boundaries, key-file parsing and permissions, and, through the real programs, replays, altered recordings, wrong keys and damage in transit ([details](#security-authenticated-udp)). |
| Metrics | The Prometheus output checked against the text format's rules, per-device numbers adding up to the totals in a live run, gaps charged to the right device, a silent client dropped without blocking others, and nonstop scraping rendering at most once per interval ([details](#monitoring-prometheus-metrics)). |
| Fuzzing | libFuzzer with ASan and UBSan on the three parsers that read untrusted network bytes and on UDP authentication, checking invariants as well as crashes. Any frame the decoder accepts must survive re-encoding unchanged. The stream decoder's byte accounting must be exact (delivered + skipped + buffered = fed). Every PUBLISH the MQTT reader parses must re-encode identically. **5 minutes per target: 174M, 11M and 4.4M inputs, no failures**, after one real finding: the MQTT reader accepted packets that MQTT 3.1.1 forbids (reserved types, invalid fixed-header flags), and it now rejects them. `fuzz_udp_auth`: 51M inputs in 5 minutes, no failures. CI fuzzes each target for 60 s on every PR. |

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every pull request and on `main`: gcc and clang with `-Werror`, ASan+UBSan and TSan (3 runs each to catch flaky races), valgrind memcheck, the aarch64 cross-build with tests under QEMU, the full suite with and without TSan **natively on ARM64 Linux** (GitHub's `ubuntu-24.04-arm` runners), and the interop test. It also runs the benchmark and posts the results to the job summary. Branch protection requires all of these, except the benchmark, to pass before anything merges into `main`.

A second workflow ([`.github/workflows/macos.yml`](.github/workflows/macos.yml)) runs the full suite, with and without TSan, on **Apple silicon runners**, which are real ARM hardware. It runs weekly and on demand (`gh workflow run macos.yml`) rather than on every PR. GitHub's free macOS arm64 runners are capacity-constrained: on PRs these jobs were repeatedly cancelled after 15 minutes without ever starting, and GitHub's annotation was "not acquired by Runner of type hosted ... due to capacity constraints". That blocked merges for reasons that had nothing to do with the code.

## Results

Measured with `python3 bench/run_bench.py` on two machines. The raw numbers are in [`bench/results-apple-m4.json`](bench/results-apple-m4.json) and [`bench/results-linux-x86_64.json`](bench/results-linux-x86_64.json).

- **Apple M4**: MacBook Air, 10 cores, macOS 26 (Darwin 25.6). This is real ARM hardware and the cleaner measurement.
- **Linux x86-64**: a shared cloud VM with 2 vCPUs (Intel Xeon @ 2.30 GHz). Three busy threads compete for two cores, so its numbers are noisy and should be read as lower bounds.

Latency runs from the sample timestamp to receipt at the collector, using the host's shared monotonic clock over loopback.

### End to end (5 s per case)

| case | M4 records/s | M4 latency p50 / p99 | Linux records/s | Linux latency p50 / p99 | frames lost (M4 / Linux) |
|---|---|---|---|---|---|
| TCP, unthrottled | **15,661,555** | 514 / 949 µs | 8,792,621 | 1144 / 4064 µs | 0 / 0 |
| UDP, 1M records/s | 1,000,581 | **95 / 176 µs** | 1,000,033 | 122 / 270 µs | 0 / 0 |
| UDP, unthrottled | 3,462,817 of 14.25M sent | n/a, backlog | 7,912,433 | 1154 / 2098 µs | 837,608 / 0 |
| TCP, 10k/s, flush 2 ms | 10,009 | 1097 / 2126 µs | 10,006 | 1144 / 2231 µs | 0 / 0 |
| TCP, 10k/s, flush 200 µs | 10,006 | **197 / 365 µs** | 10,002 | 221 / 432 µs | 0 / 0 |
| TCP, 100k/s, flush 2 ms | 100,063 | 382 / 706 µs | 100,024 | 425 / 777 µs | 0 / 0 |

No run had a CRC error or an overflow drop. Peak RSS of the gateway process is **1.6 MiB on macOS** and 4.1 MiB on Linux, where 0.37 MiB is the gateway's own anonymous memory and the rest is shared C++ runtime pages. That 0.37 MiB doesn't change between 10k and 8.8M records/s.

What the numbers show:

- **The flush timer sets latency at low rates.** At 10k readings/s a 64-record batch takes 6.4 ms to fill, so the flush timer decides when frames go out. Cutting it from 2 ms to 200 µs drops p50 latency from 1.1 ms to 0.2 ms on both machines, at the cost of more, smaller frames. That's the throughput-versus-latency choice an edge device has to make, and it is one command-line flag here.
- **UDP has no flow control, and the collector proves it.** On the M4, the unthrottled gateway sends 14.25M records/s, but the single-threaded collector keeps up with only about a quarter of that. The kernel drops the rest when the receive buffer fills. The collector counts every lost frame through sequence gaps (837,608 of them, at 64 records each), which is the point of having sequence numbers. On the 2-vCPU VM the same case loses nothing, because the sender shares cores with the collector and can't outrun it. At a sustainable 1M records/s, UDP loses nothing on either machine and has the lowest latency of any case.

### Collector crashes: what the ACKs buy

Measured on the 2-vCPU Linux VM by stopping the collector mid-stream and starting a new one on the same port.

| scenario | `--no-ack` | with ACKs (default) |
|---|---|---|
| Collector stopped (SIGTERM) at 50k records/s, 5 runs each | **64 records lost every run** (one frame) | **0 lost** in all 5 runs |
| Collector killed (`kill -9`) at full speed, 3M records, 3 runs | n/a | 32, 56 and 64 frames resent; all 3,000,000 records accounted for in every run |

The two rows show two different mechanisms:

- **Reading the connection.** After SIGTERM, the old collector had acknowledged every frame it received. In ACK mode the gateway reads the socket, so it sees the close and reconnects *before* writing into the dead connection, and nothing needs resending. In `--no-ack` mode it doesn't read, so it writes one more frame into the dead socket, and that frame is lost.
- **The retransmit window.** `kill -9` at full speed leaves frames in flight that the old collector never processed. Here the gateway resent up to a full window, and the new collector's count closes the books exactly. In run 1, 1,717,056 records were received plus 20,046 earlier frames of 64 records each acknowledged by the old collector, which adds up to 3,000,000.

### Under a slow link: the window caps throughput at one window per round trip

With ACKs, at most one retransmit window (64 frames × 64 records = 4,096 records) can be unacknowledged, so throughput can't exceed 4,096 records per round-trip time. Measured with `bench/run_window.py` through `etg-chaos-proxy` on the Linux VM, unthrottled producer, 3 s per point:

| one-way delay | RTT | window limit | with ACKs | % of limit |
|---|---|---|---|---|
| 1 ms | 2 ms | 2,048,000 records/s | 1,396,432 | 68% |
| 5 ms | 10 ms | 409,600 | 348,251 | 85% |
| 10 ms | 20 ms | 204,800 | 186,623 | 91% |
| 25 ms | 50 ms | 81,920 | 75,245 | 92% |
| 50 ms | 100 ms | 40,960 | 39,791 | 97% |

From 10 ms RTT up, the gateway runs at 85–97% of the theoretical limit. At 2 ms RTT, fixed overheads dominate: the proxy's 1 ms timer and one ACK per read. Without ACKs, the same runs reach 4.9–7.8M records/s, limited only by the proxy's 4 MB relay buffer, which confirms that the cap comes from the window.

The window size is the lever, and `--window-frames` sets it at startup. Here's the same 100 ms round trip with different windows (`bench/run_window.py --windows`, Linux VM, 3 s per point):

| window | memory | limit at 100 ms RTT | measured | % of limit | collector got all? |
|---|---|---|---|---|---|
| 64 frames (default) | 66 KiB | 40,960 records/s | 39,314 | 96% | yes |
| 256 frames | 264 KiB | 163,840 | 155,718 | 95% | yes |
| 1,024 frames | 1,056 KiB | 655,360 | 589,007 | 90% | yes |
| 4,096 frames | 4,224 KiB | 2,621,440 | **2,512,468** | 96% | yes |

Throughput scales with the window, at 90–96% of the theoretical limit, so a 4,096-frame window carries **64× more over a 100 ms link** than the default. The cost is memory: about 1 KiB per frame, all allocated when the gateway starts. That means the memory budget is known before the device ships, and it never grows with load or latency. To size it, use bandwidth × round-trip time. For example, 1M records/s at 100 ms needs about 100,000 records in flight, which is about 1,560 frames, or about 1.6 MiB.

### The ring buffer: polling policy matters more than lock-freedom

`bench_ring` moves 20M 16-byte readings from one thread to another and reports the median of 7 runs, the min–max spread, and the average ring fill level the consumer saw.

| variant | M4 Mitems/s (min–max) | M4 avg fill | Linux Mitems/s (min–max) |
|---|---|---|---|
| SPSC lock-free, single pop | 527.4 (361.7–553.4) | 92% | 81.3 (46.4–137.6) |
| SPSC lock-free, bulk pop | **34.9** (30.8–37.8) | **1%** | 64.1 (46.9–182.3) |
| SPSC lock-free, bulk pop + 2 µs backoff | **466.2** (450.0–473.1) | 8% | 178.3 (156.5–206.2) |
| mutex, single pop | 49.7 (49.4–50.4) | 29% | 7.9 (6.4–8.6) |
| mutex, bulk pop | 55.3 (52.0–56.8) | 19% | 5.5 (4.7–6.9) |
| mutex, bulk pop + 2 µs backoff | 96.8 (95.0–99.4) | 17% | 6.1 (5.0–7.9) |

On the M4 the same lock-free ring ranges from 35M to 527M items/s, a **15× spread, set by how the consumer polls**:

- **Bulk pop with constant polling is the slow case.** The consumer drains faster than the producer fills, so the ring runs about 1% full. The producer writes a slot and the consumer reads it moments later, so the slot's cache line, plus the head index, move between the two cores for almost every item.
- **Single pop is fast because the ring stays full.** A slower consumer keeps the ring about 92% full. Each side then works in cache lines the other side isn't touching, and the cached copies of the other side's index mean the shared indices are only read when the ring looks full or empty.
- **Backing off confirms it.** Same ring, same bulk pop, but the consumer waits 2 µs after any batch smaller than 32 items. The ring fills between polls and throughput goes from 34.9M to 466.2M items/s, **13.4× faster without touching the data structure**. The gateway's sender already works this way: it sleeps when its batch isn't full.
- **Lock-free still beats the mutex** in every like-for-like case except the pathological bulk-pop polling one: 10.6× for single pop and 4.8× with backoff on the M4. On Linux the mutex ring is 10–30× slower throughout.

The Linux ring numbers swing by up to 4× between runs on the shared VM, so treat them as directional only.

### CPU cost: sleep until there is work

On an edge device, CPU time is battery and heat. `bench/run_cpu.py` runs the gateway at fixed rates for 4 s and reads its CPU time (user + system, all threads) from the kernel when it exits. Each row is the median of 3 runs, with the range in brackets. Linux x86-64 VM; raw numbers in [`bench/results-cpu-linux-x86_64.json`](bench/results-cpu-linux-x86_64.json).

| records/s | before: % of one core | after: % of one core | after: CPU per record |
|---|---|---|---|
| 1 | 16.5% (16.2–17.9) | **0.9%** (0.8–1.0) | 9.5 ms |
| 100 | 18.2% (17.6–18.2) | **2.7%** (2.4–2.7) | 268 µs |
| 1,000 | 17.5% (17.4–18.0) | **6.9%** (6.8–7.7) | 69 µs |
| 10,000 | 32.2% (31.5–33.3) | **22.2%** (20.8–23.6) | 22 µs |
| 100,000 | 43.0% (40.8–44.6) | 46.3% (43.3–46.9) | 4.6 µs |
| 1,000,000 | 54.1% (52.3–56.2) | 56.9% (55.2–57.9) | 570 ns |
| unthrottled (~6M) | 147.8% (145.4–148.6) | 147.4% (143.3–148.3) | 238 ns |

**Before**, a gateway sending one reading per second used a sixth of a core doing nothing. Whenever its batch was empty or not yet full, the sender slept 50 µs and checked the ring again: about 20,000 wake-ups a second, whatever the data rate.

**After**, the sender sleeps in `poll()` until there's a reason to wake: enough readings to fill a frame, the flush deadline, the heartbeat, or (in ACK mode) an ACK arriving on the socket. The producer wakes it through a pipe used as a doorbell, and only when the sender has asked to be woken, by publishing how many readings it's waiting for. Most pushes cost the producer one uncontended atomic read-modify-write and no system call. Both sides of that handshake are read-modify-writes on the same atomic, so either the producer sees the request or the sender's re-check sees the new readings: a wake-up can't be lost between them. Every wait also has a 10 ms upper bound as a safety net.

- **Idle cost dropped 18×** (16.5% → 0.9% of a core at 1 record/s), and 2.5× at 1,000 records/s.
- **No change at 100k records/s and above.** There the frame fills within a millisecond, so the sender keeps its short 50 µs sleeps: being woken by the doorbell once per frame would cost the producer a system call about 15,000 times a second at 1M records/s, which measured worse. The remaining cost at high rates is the work itself plus the producer's pacing sleeps.
- **Latency and throughput are unchanged.** `run_bench.py` latency percentiles and unthrottled throughput are within run-to-run noise of the old code in every case.

The gateway's JSON summary also reports `cpu_s`, `cpu_pct_of_core` and `cpu_ns_per_record`. To reproduce the comparison, build the previous commit into another directory and run `python3 bench/run_cpu.py --build <that dir>`.

### Scaling: many devices, one collector

`etg-loadgen` simulates a fleet from one process: N devices, each with its own connection (and, with `--tls-dir`, its own certificate), session, sequence numbers and sensors, sending real frames on a schedule spread evenly across the interval. `bench/run_scale.py` runs it against a collector for 10 s per fleet size and measures the collector: how long the fleet takes to connect, its CPU while data flows, its peak memory, and reading latency. Every reading sent arrived in every run below (`lost` = 0, no missing frames). Linux x86-64 VM with 2 vCPUs, so the load generator and the collector share two cores and the 5000-device rows are at the machine's limit.

```bash
python3 bench/run_scale.py --devices 10 100 1000 2000 5000 --tls both          # 20 readings/s per device
python3 bench/run_scale.py --devices 10 100 1000 2000 5000 --total-rate 20000  # the same total for every N
python3 bench/run_scale.py --devices 1000 5000 --event-loop poll epoll          # old loop vs new, same build
```

**First finding: a reconnecting fleet overflowed the listen queue.** The collector called `listen()` with a backlog of 16. When more devices connect at once (after a collector restart or a network outage), the kernel drops the SYNs that don't fit and each of those devices retries only after 1, 2, 4… seconds. Measured before and after, 20 readings/s per device:

| devices | plaintext: time to connect | TLS: time to connect | TLS: devices not connected after 60 s |
|---|---|---|---|
| 1,000 | 1.02 s → **0.007 s** | 60 s → **0.68 s** | 212 → **0** |
| 2,000 | 2.06 s → **0.016 s** | 60 s → **1.35 s** | 993 → **0** |
| 5,000 | 3.10 s → **0.037 s** | 60 s → **3.34 s** | 2,736 → **0** |

The fix is a backlog of 4096 (the kernel lowers it to its own limit: `net.core.somaxconn` on Linux, 128 by default on macOS). The collector also now accepts everything waiting in one loop round (up to 256) instead of one connection per round; measured separately, that part is minor (2000 TLS devices: 1.82 s → 1.35 s). With TLS, the remaining connect time is handshake CPU, about 0.7 ms per device here. `Collector.ListenQueueHoldsAReconnectBurst` opens 120 connections while the collector isn't accepting: with the old backlog only 17 got through.

**Second finding: the collector's cost grew with connections, not with traffic, so the event loop changed.** With `poll()`, every time any socket had data the collector rebuilt the full fd list and walked every connection, so each wakeup cost O(connections). It now uses `epoll` on Linux and `kqueue` on macOS (`include/etg/event_loop.hpp`): sockets are registered once, and a wakeup returns only the ones that are ready. Both are level-triggered like `poll()`, so the rest of the loop kept its semantics. TLS handshake timeouts moved from a scan of every client to a queue in accept order, which touches only the expired ones. `--event-loop poll` keeps the old loop, so the same build measures both.

The same 20,000 readings/s (2,000 frames/s) in total, split across more devices ([raw numbers](bench/results-scale-fixed-rate-linux-x86_64.json)):

| devices | `poll()`: collector CPU | CPU per frame | `epoll`: collector CPU | CPU per frame | p99 latency, poll → epoll |
|---|---|---|---|---|---|
| 10 | 2.2% | 11 µs | 2.6% | 13 µs | 0.12 → 0.07 ms |
| 100 | 4.1% | 21 µs | 3.0% | 15 µs | 0.10 → 0.09 ms |
| 1,000 | 69.1% | 346 µs | **2.4%** | 12 µs | 0.32 → 0.09 ms |
| 2,000 | 98.6% | 494 µs | **3.0%** | 15 µs | 0.87 → 0.10 ms |
| 5,000 | 96.6% | 485 µs | **2.3%** | 12 µs | 1.67 → 0.11 ms |

With `poll()`, going from 10 to 1,000 connections made each frame over 30× more expensive, and from 2,000 on the collector needed a whole core for traffic that 10 connections carry with 2%. With `epoll` the cost per frame is flat at 11–15 µs from 10 to 5,000 devices: an idle connection costs memory, not CPU. With every device sending 20 readings/s, so the traffic grows with the fleet ([raw numbers](bench/results-scale-linux-x86_64.json)):

| devices, readings/s | plaintext: `poll()` → `epoll` CPU | p50 / p99 | TLS: `poll()` → `epoll` CPU | p50 / p99 |
|---|---|---|---|---|
| 1,000, 20k/s | 61.9% → **2.5%** | 0.18 / 0.31 → 0.03 / 0.10 ms | 69.0% → **5.3%** | 0.20 / 0.36 → 0.05 / 0.14 ms |
| 2,000, 40k/s | 99.4% → **4.4%** | 0.44 / 0.89 → 0.03 / 0.10 ms | 89.2% → **7.9%** | 0.40 / 1.02 → 0.04 / 0.21 ms |
| 5,000, 100k/s | 99.0% → **9.7%** | 1.35 / 2.58 → 0.02 / 0.20 ms | 73.8% → **14.8%** | 1.32 / 3.11 → 0.03 / 0.92 ms |

At 5,000 devices, `poll()` was close to a full core and kept up only by finding several sockets ready per wakeup. Memory is unchanged: about 4.5 KB per plaintext connection and 47 KB per TLS connection (OpenSSL's buffers), 241 MB for 5,000 TLS devices. The connect times in the first table are unchanged too; with TLS they are handshake CPU. The `Poller` tests run against every backend the build has (poll and epoll on Linux, poll and kqueue on macOS), and `ETG_TEST_EVENT_LOOP=poll ctest` runs every collector test on the old loop.

## Repository layout

```
include/etg/   ring_buffer.hpp  crc32.hpp  protocol.hpp  sensor.hpp  transport.hpp  gateway.hpp  collector.hpp
               retransmit_window.hpp  chaos_proxy.hpp  mqtt.hpp  mqtt_bridge.hpp  tls.hpp  udp_auth.hpp
               metrics.hpp  cli.hpp  loadgen.hpp  event_loop.hpp
src/           protocol.cpp  transport.cpp  gateway.cpp  collector.cpp  chaos_proxy.cpp
               mqtt.cpp  mqtt_bridge.cpp  tls.cpp  udp_auth.cpp  metrics.cpp  loadgen.cpp  event_loop.cpp  *_main.cpp
collector/     collector.py               reference collector in Python
tests/         GoogleTest suites (unit, end-to-end, no-allocation)
bench/         bench_ring.cpp, run_bench.py, run_window.py, run_cpu.py, run_scale.py, results-*.json
cmake/         aarch64-linux-gnu.cmake    cross-compilation toolchain
fuzz/          libFuzzer targets and seed-corpus generator
docs/          THREAT_MODEL.md
scripts/       interop_test.sh  make_certs.sh  make_udp_keys.sh  tls_smoke_test.sh  demo_check.py
Dockerfile     one image with the gateway, collector and chaos proxy
compose.yaml   the Docker demo
demo/          Mosquitto, Prometheus and Grafana configuration, and the dashboard
```

## Known limitations and next steps

- **One collector thread.** With `epoll` a single thread handles 5,000 devices at 100,000 readings/s with 10–15% of a core ([measured](#scaling-many-devices-one-collector)), so this is far from the limit, but past that the next step would be several event loops sharing the listening socket (`SO_REUSEPORT`).
- **Delivery across a collector restart is at-least-once, not exactly-once.** Frames the old collector received but hadn't acknowledged yet are resent, so the new one can see up to a window's worth of records again. Exactly-once would need the collector to persist its per-session sequence state, for example next to wherever it stores the data.
- **A corrupted final frame waits for the ACK timeout.** Both collectors NACK a frame the CRC rejects, but a gap only shows up when a later frame arrives. If the last frame of a run is corrupted, nothing reveals it, and it's resent only after the 2 s ACK timeout.
- **The window size isn't automatic.** `--window-frames` is set by hand for the link it will run on. Adapting it to the measured round-trip time at run time, the way TCP grows its congestion window, would remove that step, within a fixed memory ceiling.
- **Weak memory ordering is tested on real ARM on every PR.** QEMU user mode on an x86 host doesn't model ARM's weaker memory ordering, so every PR also runs the full suite, including the ring buffer's two-thread stress tests and ThreadSanitizer, natively on ARM64 Linux. Apple silicon is covered by the weekly macOS workflow and by native runs on an Apple M4. What's still missing is an embedded-class ARM board, such as a Raspberry Pi or a Snapdragon dev kit, where cache sizes and core counts are closer to a real edge device.
- **The chaos proxy works above TCP.** It delays, aborts and drops at the application level, which is what the ACK window has to handle. It doesn't reproduce packet-level loss inside a TCP connection, which the kernel's own retransmission hides from the application anyway. Kernel-level emulation (`tc netem`) needs a kernel module and root, and wasn't available in every test environment.
- **The MQTT bridge is plain MQTT 3.1.1 with QoS 0 and 1.** QoS 1 means at-least-once delivery to the broker, so a consumer can see a frame twice after a reconnect and should deduplicate by `(device, session, seq)`. There's no TLS or username/password yet, which a real deployment to a shared broker would need.
- **TLS has no certificate revocation yet.** A device certificate can't be revoked on its own; cutting off one device means a new CA, or a short certificate lifetime. A CRL check is a small addition. There's also no session resumption, so every reconnect pays a full handshake (about 1.9 ms).
- **Security gaps** are listed in the [threat model](docs/THREAT_MODEL.md#open-gaps), each with what closing it would take. The main ones: certificates can't be revoked, UDP is authenticated but not encrypted, its replay protection across collector restarts relies on synced clocks, and there's no limit on connections or rate of datagrams.
- Stretch goals: closing those gaps, TLS and authentication for MQTT, key rotation, and a window size that adapts to the measured round-trip time.

## License

MIT
