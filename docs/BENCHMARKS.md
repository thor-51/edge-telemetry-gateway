# Benchmarks

Throughput, latency, CPU and scaling, with the raw numbers next to each table. Back to the [README](../README.md).

## Results

Measured with `python3 bench/run_bench.py` on two machines. The raw numbers are in [`bench/results-apple-m4.json`](../bench/results-apple-m4.json) and [`bench/results-linux-x86_64.json`](../bench/results-linux-x86_64.json).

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

On an edge device, CPU time is battery and heat. `bench/run_cpu.py` runs the gateway at fixed rates for 4 s and reads its CPU time (user + system, all threads) from the kernel when it exits. Each row is the median of 3 runs, with the range in brackets. Linux x86-64 VM; raw numbers in [`bench/results-cpu-linux-x86_64.json`](../bench/results-cpu-linux-x86_64.json).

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

The same 20,000 readings/s (2,000 frames/s) in total, split across more devices ([raw numbers](../bench/results-scale-fixed-rate-linux-x86_64.json)):

| devices | `poll()`: collector CPU | CPU per frame | `epoll`: collector CPU | CPU per frame | p99 latency, poll → epoll |
|---|---|---|---|---|---|
| 10 | 2.2% | 11 µs | 2.6% | 13 µs | 0.12 → 0.07 ms |
| 100 | 4.1% | 21 µs | 3.0% | 15 µs | 0.10 → 0.09 ms |
| 1,000 | 69.1% | 346 µs | **2.4%** | 12 µs | 0.32 → 0.09 ms |
| 2,000 | 98.6% | 494 µs | **3.0%** | 15 µs | 0.87 → 0.10 ms |
| 5,000 | 96.6% | 485 µs | **2.3%** | 12 µs | 1.67 → 0.11 ms |

With `poll()`, going from 10 to 1,000 connections made each frame over 30× more expensive, and from 2,000 on the collector needed a whole core for traffic that 10 connections carry with 2%. With `epoll` the cost per frame is flat at 11–15 µs from 10 to 5,000 devices: an idle connection costs memory, not CPU. With every device sending 20 readings/s, so the traffic grows with the fleet ([raw numbers](../bench/results-scale-linux-x86_64.json)):

| devices, readings/s | plaintext: `poll()` → `epoll` CPU | p50 / p99 | TLS: `poll()` → `epoll` CPU | p50 / p99 |
|---|---|---|---|---|
| 1,000, 20k/s | 61.9% → **2.5%** | 0.18 / 0.31 → 0.03 / 0.10 ms | 69.0% → **5.3%** | 0.20 / 0.36 → 0.05 / 0.14 ms |
| 2,000, 40k/s | 99.4% → **4.4%** | 0.44 / 0.89 → 0.03 / 0.10 ms | 89.2% → **7.9%** | 0.40 / 1.02 → 0.04 / 0.21 ms |
| 5,000, 100k/s | 99.0% → **9.7%** | 1.35 / 2.58 → 0.02 / 0.20 ms | 73.8% → **14.8%** | 1.32 / 3.11 → 0.03 / 0.92 ms |

At 5,000 devices, `poll()` was close to a full core and kept up only by finding several sockets ready per wakeup. Memory is unchanged: about 4.5 KB per plaintext connection and 47 KB per TLS connection (OpenSSL's buffers), 241 MB for 5,000 TLS devices. The connect times in the first table are unchanged too; with TLS they are handshake CPU. The `Poller` tests run against every backend the build has (poll and epoll on Linux, poll and kqueue on macOS), and `ETG_TEST_EVENT_LOOP=poll ctest` runs every collector test on the old loop.
