# Security

Mutual TLS for TCP and authenticated UDP: how each works, what it costs, and how it is tested. The [threat model](THREAT_MODEL.md) lists each attack, what stops it and the test that shows it. Back to the [README](../README.md).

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

**What it costs.** Measured with `python3 bench/run_tls.py` on the Linux VM, median of 3 runs of 4 s each ([raw numbers](../bench/results-tls-linux-x86_64.json)):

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

**What it costs.** Measured with `python3 bench/run_udp_auth.py`, median of 3 runs of 4 s each ([raw numbers](../bench/results-udp-auth-linux-x86_64.json)):

| rate (records/s) | gateway CPU (% of a core), plain / HMAC | accepted | rejected |
|---|---|---|---|
| 10,000 | 17.5 / 18.1 | 100% | 0 |
| 100,000 | 35.4 / 36.9 | 100% | 0 |
| 1,000,000 | 49.1 / 50.1 | 100% | 0 |
| unthrottled | 8.25M / **6.90M** records/s | 100% | 0 |

- **At fixed rates, authentication costs 1–1.5 points of a core.**
- **Unthrottled, it costs 16–22% of throughput** (two separate sweeps on the VM). The gateway's sender thread is the bottleneck there, and signing adds about 2 µs per frame, around 30 ns per record.
- **Each datagram is 24 bytes larger**: 1,068 instead of 1,044 bytes for a full frame, 2.3%.
