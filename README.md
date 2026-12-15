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

CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs on every push: gcc and clang with `-Werror`, ASan+UBSan and TSan (3 runs each to catch flaky races), valgrind memcheck, the aarch64 cross-build with tests under QEMU, the full suite with and without TSan on **macOS Apple silicon runners** (real ARM hardware), and the interop test. It also runs the benchmark and posts the results to the job summary.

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

## Repository layout

```
include/etg/   ring_buffer.hpp  crc32.hpp  protocol.hpp  sensor.hpp  transport.hpp  gateway.hpp  collector.hpp
src/           protocol.cpp  transport.cpp  gateway.cpp  collector.cpp  gateway_main.cpp  collector_main.cpp
collector/     collector.py               reference collector in Python
tests/         GoogleTest suites (unit, end-to-end, no-allocation)
bench/         bench_ring.cpp, run_bench.py, results-apple-m4.json, results-linux-x86_64.json
cmake/         aarch64-linux-gnu.cmake    cross-compilation toolchain
scripts/       interop_test.sh
```

## Known limitations and next steps

- **TCP alone isn't end-to-end delivery.** If the collector dies, frames already accepted by the kernel's send buffer are lost. The collector *detects* this exactly (as a sequence gap; the restart test measures it), but it can't recover them. The fix is application-level ACKs, with the gateway keeping unacknowledged frames in a fixed-size retransmit window.
- **Weak memory ordering is now tested on real ARM**, not only under QEMU. QEMU user mode on an x86 host doesn't model ARM's weaker memory ordering, so CI also runs the full suite, including the ring buffer's two-thread stress tests and ThreadSanitizer, on Apple silicon runners. The suite also passes natively on an Apple M4. Testing on a Linux ARM board (a Raspberry Pi or a Graviton instance) is still a useful next step.
- Stretch goals: an MQTT bridge on the collector, TLS for the TCP link, and a `tc netem`-based test with real packet loss and delay.

## License

MIT
