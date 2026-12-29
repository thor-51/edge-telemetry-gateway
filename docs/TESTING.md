# Testing

What the tests check, how CI runs them, and how to fuzz and run the sanitizers yourself. Back to the [README](../README.md).

## Testing

CTest runs 169 tests. Two binaries contain 165 GoogleTest cases. Four CLI tests check that each program prints its name and the CMake project version for `--version`. Separate scripts check cross-language interoperability and run the real programs with TLS and with UDP authentication.

| area | what is checked |
|---|---|
| Ring buffer | FIFO order, full/empty edges, wrap-around, bulk pop across the wrap. Two threads move 200k items and every item must arrive exactly once, in order. The same tests run against the lock-free and mutex versions (typed tests). |
| CRC-32 | Standard check values, incremental equals one-shot, every single-bit flip detected. |
| Protocol | Round trip for every batch size from 0 to 64 (floats bit-exact); every truncation reports `NeedMore`; **all 288 single-bit flips of a frame are rejected**; each header error is distinguished. |
| Stream decoder | Correct frames for read sizes from 1 byte to 100 KB; skips leading garbage; resyncs after a corrupt frame; 200 KB of random noise (with planted magic bytes) yields zero false frames; a fake header at the end of the stream can't hide the real frames behind it. |
| Retransmit window | Cumulative ACKs release older frames, stale and duplicate ACKs release nothing, slots are reused across wrap-around, and sequence numbers compare correctly across the 32-bit wrap. |
| End to end | Real gateway and collector over loopback. TCP delivers 50,000 of 50,000 records exactly once. Injected UDP drops show up as sequence gaps. Injected corruption is caught by the CRC (UDP: exact count). **Over TCP, corrupted frames are recovered by NACK: 20,000 of 20,000 records with 5% of frames corrupted** (29 corrupted, 29 resent), while `--no-ack` keeps skipping and counting them. The gateway reconnects when the collector starts late. **A collector restart mid-stream loses no records.** Against a server that reads but never ACKs, the window fills at 64 frames, the ACK timeout fires, and the gateway reconnects and resends the window. With the link down, the gateway drops or blocks as configured. |
| No allocation | Replaces global `operator new` with a counting version and asserts **zero heap allocations** during ring operations, encode/decode, and 500 ms of the full running pipeline (producer, sender, UDP and collector threads). With TLS, OpenSSL's allocations are counted too: zero `operator new`, and OpenSSL's per-record allocations are bounded ([details](SECURITY.md#security-mutual-tls)). |
| TLS | Delivery with TLS on: exactly once, NACK recovery, collector restart, and connections aborted mid-record by the chaos proxy. Refusals: wrong CA, expired, no certificate, no device id, a device posing as another, a TLS 1.2 client, plaintext against TLS and back, an impostor collector, wrong server name, a device certificate used as a server, and a private key others can read. Idle connections can't block real ones. The test PKI is built in memory with OpenSSL's API, so each test gets exactly the certificate it needs. `scripts/tls_smoke_test.sh` checks the certificate script and the command-line flags. |
| Chaos | Gateway and collector with `etg-chaos-proxy` between them. With no faults, the proxy is transparent. **Connections aborted every ~200 ms at 50k records/s: with ACKs, 100,000 of 100,000 records arrive exactly once** (9 resets, 9 frames resent). Without ACKs, the same run loses 576 records, one frame in flight per reset. UDP datagrams dropped on the path show up as collector sequence gaps one for one. **Resets and 3% corruption together: 100,000 of 100,000 records exactly once** (9 resets, 51 frames resent by NACK, 18 by the window). With 25 ms each way, throughput stays under one window per round trip. |
| Interop | `scripts/interop_test.sh` runs the C++ gateway against the Python collector, which was written separately from the spec, including its ACKs and NACKs. Over TCP with 5% corruption, **every record must arrive** (for example, 23 frames corrupted, 23 NACKed by Python and resent by C++, 20,000 of 20,000). Over UDP, the CRC must catch every corrupted frame. |
| MQTT | **Codec:** exact bytes against the MQTT 3.1.1 spec, including every remaining-length boundary in the spec's table. **Client, against a real Mosquitto:** 200 QoS 0 messages arrive in order, and 50 QoS 1 publishes are each PUBACKed. For keepalive, of two idle clients the broker drops the silent one and keeps the pinging one; removing the ping makes this test fail. **Bridge:** 20,000 of 20,000 records reach a subscriber. With the broker dead, the collector still gets every record at full speed while the bridge queues up to its limit and counts the rest. With the broker starting late, everything queued is delivered. With the broker killed and restarted mid-stream, every message is PUBACKed (8 in-flight messages resent). These tests skip themselves when Mosquitto isn't installed, and CI fails if they skip. |
| Authenticated UDP | The tag format checked against an independent HMAC computation, every single-bit flip and truncation rejected, devices limited to their own key, the time window at its boundaries, key-file parsing and permissions, and, through the real programs, replays, altered recordings, wrong keys and damage in transit ([details](SECURITY.md#security-authenticated-udp)). |
| Metrics | The Prometheus output checked against the text format's rules, per-device numbers adding up to the totals in a live run, gaps charged to the right device, a silent client dropped without blocking others, and nonstop scraping rendering at most once per interval ([details](USAGE.md#monitoring-prometheus-metrics)). |
| Fuzzing | libFuzzer with ASan and UBSan on the three parsers that read untrusted network bytes and on UDP authentication, checking invariants as well as crashes. Any frame the decoder accepts must survive re-encoding unchanged. The stream decoder's byte accounting must be exact (delivered + skipped + buffered = fed). Every PUBLISH the MQTT reader parses must re-encode identically. **5 minutes per target: 174M, 11M and 4.4M inputs, no failures**, after one real finding: the MQTT reader accepted packets that MQTT 3.1.1 forbids (reserved types, invalid fixed-header flags), and it now rejects them. `fuzz_udp_auth`: 51M inputs in 5 minutes, no failures. CI fuzzes each target for 60 s on every PR. |

CI ([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)) runs on every pull request and on `main`: gcc and clang with `-Werror`, ASan+UBSan and TSan (3 runs each to catch flaky races), valgrind memcheck, the aarch64 cross-build with tests under QEMU, the full suite with and without TSan **natively on ARM64 Linux** (GitHub's `ubuntu-24.04-arm` runners), and the interop test. It also runs the benchmark and posts the results to the job summary. Branch protection requires all of these, except the benchmark, to pass before anything merges into `main`.

A second workflow ([`.github/workflows/macos.yml`](../.github/workflows/macos.yml)) runs the full suite, with and without TSan, on **Apple silicon runners**, which are real ARM hardware. It runs weekly and on demand (`gh workflow run macos.yml`) rather than on every PR. GitHub's free macOS arm64 runners are capacity-constrained: on PRs these jobs were repeatedly cancelled after 15 minutes without ever starting, and GitHub's annotation was "not acquired by Runner of type hosted ... due to capacity constraints". That blocked merges for reasons that had nothing to do with the code.

## Fuzzing

Needs Clang with libFuzzer (Linux: `apt-get install clang libclang-rt-18-dev`; Apple's Clang doesn't include libFuzzer, so on macOS use Homebrew's `llvm`):

```bash
CXX=clang++ cmake -S . -B build-fuzz -DETG_FUZZ=ON -DETG_BUILD_TESTS=OFF
cmake --build build-fuzz
python3 fuzz/make_corpus.py corpus
./build-fuzz/fuzz_mqtt corpus/mqtt -max_total_time=300    # also fuzz_frame, fuzz_stream, fuzz_udp_auth
```

## Sanitizers, valgrind, ARM

```bash
cmake -S . -B build-asan -DETG_SANITIZER=address   # ASan + UBSan
cmake -S . -B build-tsan -DETG_SANITIZER=thread    # ThreadSanitizer
valgrind --leak-check=full ./build/etg_tests

# aarch64 cross-build; ctest runs the binaries through qemu-aarch64
sudo apt-get install g++-aarch64-linux-gnu qemu-user
cmake -S . -B build-arm64 -DCMAKE_TOOLCHAIN_FILE=cmake/aarch64-linux-gnu.cmake
cmake --build build-arm64 && ctest --test-dir build-arm64
```
