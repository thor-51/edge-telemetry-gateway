# Edge Telemetry Gateway

[![CI](https://github.com/thor-51/edge-telemetry-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/thor-51/edge-telemetry-gateway/actions/workflows/ci.yml)
![C++17](https://img.shields.io/badge/C%2B%2B-17-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Edge devices sample sensors and stream the readings to a collector, over links that drop, stall and get attacked. This project is both ends of that link, in C++17: a **gateway** for each device and a **collector** on the cloud side, with a binary protocol between them that loses nothing when connections break, and that only accepts data from devices that can prove who they are.

![System overview: gateways send frames over TCP with mutual TLS or over UDP with HMAC tags to the collector, which forwards to MQTT and serves Prometheus metrics for Grafana](docs/images/architecture.svg)

## Highlights

- **Nothing is lost when the network breaks.** The collector acknowledges what it has, and the gateway keeps every frame until it's acknowledged: with connections aborted every ~200 ms, 100,000 of 100,000 readings arrive exactly once. Corrupted frames are asked for again by number. ([how](docs/ARCHITECTURE.md#architecture))
- **Secure by default.** TCP runs over mutual TLS 1.3 with a certificate per device, and a device can only send as itself. UDP datagrams carry an HMAC-SHA256 tag and can't be replayed. Neither program starts without credentials. The [threat model](docs/THREAT_MODEL.md) lists every attack, what stops it, and the test that shows it. ([details](docs/SECURITY.md))
- **Written like embedded code.** A lock-free ring buffer between threads, fixed-size buffers, and no heap allocation in steady state, which a test enforces by counting every `operator new`. 15.6 million readings/s over TCP on an Apple M4. ([benchmarks](docs/BENCHMARKS.md))
- **One collector, thousands of devices.** An epoll/kqueue event loop handles 5,000 devices sending 100,000 readings/s with about 10% of one core; the `poll()` loop it replaced needed a whole core. Measured with a load generator that simulates the fleet. ([scaling](docs/BENCHMARKS.md#scaling-many-devices-one-collector))
- **Tested hard.** 165 tests, including real networks with faults injected, plus fuzzing, AddressSanitizer, ThreadSanitizer, valgrind and native ARM64 on every pull request, and a Python collector written separately from the spec to check interoperability. ([testing](docs/TESTING.md))
- **Observable.** Prometheus metrics per device and sensor, an MQTT bridge, and a Grafana dashboard. The whole system runs in Docker with one command.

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

## Build and run

Requires CMake ≥ 3.16 (3.20 for the `ctest` command below), a C++17 compiler and OpenSSL 3 (Debian/Ubuntu: `apt install libssl-dev`; macOS: `brew install openssl@3`).

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Make certificates, then run a collector and a gateway in two terminals:

```bash
scripts/make_certs.sh certs 1 2      # a CA, a collector certificate, devices 1 and 2
./build/etg-collector --port 9000 --tls-ca certs/ca.crt --tls-cert certs/collector.crt --tls-key certs/collector.key
./build/etg-gateway   --port 9000 --device-id 1 --rate 10000 --duration 10 --stats-interval 1 \
    --tls-ca certs/ca.crt --tls-cert certs/device-1.crt --tls-key certs/device-1.key
```

[docs/USAGE.md](docs/USAGE.md) has every option, with examples: UDP, the chaos proxy, the load generator, MQTT and metrics.

## Documentation

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to build, test, and submit changes.

| | |
|---|---|
| [Architecture and wire protocol](docs/ARCHITECTURE.md) | Threads, the ring buffer, ACKs, NACKs and the retransmit window, and the frame format byte by byte. |
| [Security](docs/SECURITY.md) | Mutual TLS and authenticated UDP: design, cost, and tests. |
| [Threat model](docs/THREAT_MODEL.md) | Every attack considered, what stops it, the test that shows it, and the gaps still open. |
| [Benchmarks](docs/BENCHMARKS.md) | Throughput, latency, CPU cost, behaviour under a slow link, and scaling to thousands of devices. |
| [Testing](docs/TESTING.md) | What each group of tests checks, CI, fuzzing and sanitizers. |
| [Running it](docs/USAGE.md) | All programs and options, the MQTT bridge, and Prometheus metrics. |
| [Changelog](CHANGELOG.md) | What each release added. |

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
docs/          ARCHITECTURE.md  SECURITY.md  THREAT_MODEL.md  BENCHMARKS.md  TESTING.md  USAGE.md  images/
scripts/       interop_test.sh  make_certs.sh  make_udp_keys.sh  tls_smoke_test.sh  demo_check.py
               check_threat_model.py  check_links.py   documentation checks, run in CI
Dockerfile     one image with the gateway, collector and chaos proxy
compose.yaml   the Docker demo
demo/          Mosquitto, Prometheus and Grafana configuration, and the dashboard
```

## Known limitations and next steps

- **One collector thread.** With `epoll` a single thread handles 5,000 devices at 100,000 readings/s with 10–15% of a core ([measured](docs/BENCHMARKS.md#scaling-many-devices-one-collector)), so this is far from the limit, but past that the next step would be several event loops sharing the listening socket (`SO_REUSEPORT`).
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
