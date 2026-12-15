# Edge Telemetry Gateway

[![CI](https://github.com/thor-51/edge-telemetry-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/thor-51/edge-telemetry-gateway/actions/workflows/ci.yml)

A small C++17 daemon for an edge device. It samples simulated sensors, buffers readings in a lock-free ring buffer, packs them into a compact binary protocol with sequence numbers and a CRC-32, and ships them over TCP or UDP to a cloud-side collector. The collector exists in C++ and in Python.

It is written the way embedded code is: fixed-size buffers, no heap allocation on the hot path (a test checks this), RAII ownership of every resource, and explicit byte-level serialization. It builds and passes its tests on x86-64 and on aarch64 under QEMU.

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

**Threads and ownership.** The producer is the only writer of the ring's head and the sender is the only writer of its tail. Each index sits on its own 64-byte cache line, next to that side's cached copy of the other index, so the threads don't false-share. They synchronize with one acquire/release pair per operation and no locks. All of the sender's working memory (the batch and the frame buffer) is fixed-size `std::array` on its own stack.

**Backpressure.** If the link is slow or down, the sender stops draining and the ring fills. The producer then applies `--overflow`: `drop` keeps sampling and counts what was lost, and `block` slows sampling to the link's pace. Both cases are tested with the link down.

**Reliability.** Over TCP, a failed send closes the socket. The sender reconnects with exponential backoff and ±20% jitter (100 ms up to 5 s) and resends the same frame bytes. The collector drops any resulting duplicates by `(device_id, session_id, seq)`. Over UDP nothing is retried, and the collector reports losses as sequence gaps. Each gateway start picks a random `session_id`, so a restarted gateway (seq back to 0) isn't mistaken for a run of duplicates.

## Wire protocol

All fields are little-endian and written byte by byte. There is no struct casting, so the format doesn't depend on host endianness or padding. Each frame is a 16-byte header, then N 16-byte records (N ≤ 64), then a 4-byte CRC-32 (IEEE, the same as `zlib.crc32`) over the header and payload. Maximum frame size is 1044 bytes, which fits in a single Ethernet MTU.

| offset | size | header field | | offset | size | record field |
|---|---|---|---|---|---|---|
| 0 | 2 | magic `0x4754` | | 0 | 8 | timestamp_us |
| 2 | 1 | version = 1 | | 8 | 4 | value (float32) |
| 3 | 1 | type (1 data, 2 heartbeat) | | 12 | 2 | sensor_id |
| 4 | 2 | device_id | | 14 | 1 | kind |
| 6 | 2 | session_id | | 15 | 1 | reserved |
| 8 | 4 | seq | | | | |
| 12 | 2 | record_count | | | | |
| 14 | 2 | payload_len (= count × 16) | | | | |

The TCP collector uses a streaming decoder with a fixed 4 KiB buffer. It reassembles frames that arrive split across reads or packed together in one read. On a bad CRC or a bad header it drops one byte and scans for the next magic, so one corrupt frame never loses the frames after it.

## Build and run

Requires CMake ≥ 3.16 and a C++17 compiler. GoogleTest comes from the system when it's installed (`libgtest-dev`); otherwise CMake fetches it from source.

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Run a collector and a gateway in two terminals:

```bash
./build/etg-collector --proto tcp --port 9000
./build/etg-gateway   --proto tcp --port 9000 --rate 10000 --duration 10 --stats-interval 1
```

Either one prints a one-line JSON summary on exit. Some useful variations:

```bash
# Python collector (standard library only)
python3 collector/collector.py --proto udp --port 9000

# UDP with 5% of frames dropped and 5% corrupted; the collector reports both
./build/etg-gateway --proto udp --port 9000 --rate 20000 --duration 5 --drop-rate 0.05 --corrupt-rate 0.05

# Kill the collector mid-run and restart it: the gateway reconnects with backoff
./build/etg-gateway --proto tcp --port 9000 --rate 5000 --stats-interval 1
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

## Testing

There are 48 GoogleTest cases in two binaries, plus a cross-language interop script.

| area | what is checked |
|---|---|
| Ring buffer | FIFO order, full/empty edges, wrap-around, bulk pop across the wrap. Two threads move 200k items and every item must arrive exactly once, in order. The same tests run against the lock-free and mutex versions (typed tests). |
| CRC-32 | Standard check values, incremental equals one-shot, every single-bit flip detected. |
| Protocol | Round trip for every batch size from 0 to 64 (floats bit-exact); every truncation reports `NeedMore`; **all 288 single-bit flips of a frame are rejected**; each header error is distinguished. |
| Stream decoder | Correct frames for read sizes from 1 byte to 100 KB; skips leading garbage; resyncs after a corrupt frame; 200 KB of random noise (with planted magic bytes) yields zero false frames. |
| End to end | Real gateway and collector over loopback. TCP delivers 50,000 of 50,000 records exactly once. Injected UDP drops show up as sequence gaps. Injected corruption is caught by the CRC (UDP: exact count). The TCP stream resyncs and recovers every good frame. The gateway reconnects when the collector starts late and when it restarts mid-stream. With the link down, the gateway drops or blocks as configured. |
| No allocation | Replaces global `operator new` with a counting version and asserts **zero heap allocations** during ring operations, encode/decode, and 500 ms of the full running pipeline (producer, sender, UDP and collector threads). |
| Interop | `scripts/interop_test.sh` runs the C++ gateway against the Python collector, written separately from the spec, with and without injected corruption. |

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push: gcc and clang with `-Werror`, ASan+UBSan and TSan (3 runs each to catch flaky races), valgrind memcheck, the aarch64 cross-build with tests under QEMU, and the interop test. It also runs the benchmark and posts the results to the job summary.

## Results

Measured with `python3 bench/run_bench.py` on a 2-vCPU cloud VM (Intel Xeon @ 2.30 GHz, Linux 6.18). The collector and gateway share those two cores, so these are lower bounds rather than a tuned setup. Latency runs from the sample timestamp to receipt at the collector, using the shared monotonic clock over loopback.

**Ring buffer**, producer thread to consumer thread, 16-byte items, median of 5 runs of 20M items:

| variant | million items/s |
|---|---|
| SPSC lock-free, single pop | 31.5 |
| SPSC lock-free, bulk pop | 43.9 |
| mutex, single pop | 8.6 |
| mutex, bulk pop | 4.3 |

**End to end**, 5 s per case:

| case | records/s delivered | frames lost | CRC errors | latency p50 / p99 / p99.9 | gateway peak RSS / own (anon) memory |
|---|---|---|---|---|---|
| TCP, unthrottled | 9,907,064 | 0 | 0 | 1074 / 4004 / 4687 µs | 4.2 MiB / 0.37 MiB |
| UDP, unthrottled | 8,472,026 | 0 | 0 | 1120 / 2469 / 4081 µs | 4.1 MiB / 0.37 MiB |
| TCP, 10k/s, flush 2 ms | 10,005 | 0 | 0 | 1131 / 2210 / 2240 µs | 4.1 MiB / 0.37 MiB |
| TCP, 10k/s, flush 200 µs | 10,001 | 0 | 0 | 212 / 373 / 436 µs | 4.0 MiB / 0.37 MiB |
| TCP, 100k/s, flush 2 ms | 100,016 | 0 | 0 | 400 / 758 / 835 µs | 4.1 MiB / 0.37 MiB |

What the numbers show:

- **Lock-free versus mutex.** The SPSC ring is 3.7× faster than the mutex ring for single pops and about 10× faster for bulk pops. With a mutex, bulk popping makes things worse: the consumer holds the lock longer, so the producer stalls more.
- **The flush timer sets latency at low rates.** At 10k readings/s a 64-record batch takes 6.4 ms to fill, so the 2 ms flush timer decides when frames go out. Cutting it to 200 µs drops p50 latency from 1.1 ms to 0.2 ms, at the cost of more, smaller frames. That's the throughput-versus-latency tradeoff an edge device has to pick.
- **Memory doesn't grow with load.** The gateway's own (anonymous) memory is 0.37 MiB at 10k/s and at 10M/s alike. Most of the 4 MiB peak RSS is shared C++ runtime library pages.

Run `python3 bench/run_bench.py` to reproduce these numbers on your own machine.

## Repository layout

```
include/etg/   ring_buffer.hpp  crc32.hpp  protocol.hpp  sensor.hpp  transport.hpp  gateway.hpp  collector.hpp
src/           protocol.cpp  transport.cpp  gateway.cpp  collector.cpp  gateway_main.cpp  collector_main.cpp
collector/     collector.py               reference collector in Python
tests/         GoogleTest suites (unit, end-to-end, no-allocation)
bench/         bench_ring.cpp, run_bench.py, results.json
cmake/         aarch64-linux-gnu.cmake    cross-compilation toolchain
scripts/       interop_test.sh
```

## Known limitations and next steps

- **TCP alone isn't end-to-end delivery.** If the collector dies, frames already accepted by the kernel's send buffer are lost. The collector *detects* this exactly (as a sequence gap; the restart test measures it), but it can't recover them. The fix is application-level ACKs, with the gateway keeping unacknowledged frames in a fixed-size retransmit window.
- **QEMU user mode on an x86 host doesn't model ARM's weaker memory ordering**, so the aarch64 run proves the code builds and behaves correctly on ARM, not that the atomics are correct under weak ordering. That argument rests on the acquire/release pairing plus ThreadSanitizer. Running on real ARM hardware (a Raspberry Pi or a Graviton instance) would close the gap.
- Stretch goals: an MQTT bridge on the collector, TLS for the TCP link, and a `tc netem`-based test with real packet loss and delay.

## License

MIT
