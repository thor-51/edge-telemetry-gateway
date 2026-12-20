# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Numbers in brackets are pull requests.

## [1.0.0] - 2026-12-20

The first release: a gateway and a collector that deliver every reading over unreliable links, accept data only from devices that can prove who they are, and handle thousands of devices from one collector thread.

### Core

- Gateway: simulated sensors, a lock-free single-producer, single-consumer ring buffer between the sampling and sending threads, and a compact binary frame format with sequence numbers and a CRC-32. TCP and UDP, with reconnects (exponential backoff with jitter) and a choice of dropping or blocking when the link is down.
- No heap allocation in steady state, enforced by a test that counts every `operator new`.
- The sender sleeps until there is work instead of polling, so a gateway sending one reading per second uses 0.9% of a core instead of 16.5% [#17].

### Reliable delivery

- Cumulative ACKs and a retransmit window: frames are kept until the collector has them, and resent after a reconnect [#6].
- Selective NACKs: a frame rejected by the CRC is asked for again by number, and only that frame is resent [#11].
- The retransmit window is configurable with `--window-frames`, and the benchmarks show it caps throughput at one window per round trip [#13].
- `etg-chaos-proxy`: delays, connection resets, path loss and corruption between the two ends, to test all of the above against real failures [#9].
- Fixed: a corrupted final frame could not be recovered [#7].

### Security

- Mutual TLS 1.3 between gateway and collector, with a certificate per device. The collector only accepts frames a device sends as itself [#18].
- Authenticated UDP: an HMAC-SHA256 tag on every datagram with a key per device, and replay protection [#19].
- Secure by default: the programs refuse to start without credentials unless `--insecure` is given [#21].
- A threat model with every attack considered, what stops it, and the test that shows it. CI checks that every cited test exists [#20].
- libFuzzer on every parser of network bytes. It found that the MQTT reader accepted packets the specification forbids, which it now rejects [#16].

### Integration and observability

- A Python collector written separately from the spec, including ACKs and NACKs, tested against the C++ gateway [#14].
- An MQTT 3.1.1 bridge (QoS 0 and 1) that forwards everything the collector accepts to a broker, without ever slowing the collector down [#15].
- Prometheus metrics: totals, per device, per sensor, and a latency histogram [#22].
- A Docker demo of the whole system with one command: three devices (one behind a flaky network), two attackers that are refused, Mosquitto, Prometheus and Grafana, checked end to end in CI [#23], [#24].

### Scale

- `etg-loadgen` simulates thousands of devices from one process, and `bench/run_scale.py` measures the collector as the fleet grows [#25].
- Fixed: a reconnecting fleet overflowed the collector's listen queue (backlog 16); with TLS, 212 of 1,000 devices were still not connected after 60 s. Now all connect in 0.66 s [#25].
- The collector's event loop uses epoll on Linux and kqueue on macOS instead of `poll()`: 5,000 devices sending 100,000 readings/s take about 10% of a core instead of a whole core [#26], [#27].
- Idle sessions are freed and live sessions are capped, so the collector's memory stays bounded. A session that returns after a long outage continues where it was [#28].

### Documentation and tooling

- A one-screen README with an architecture diagram, and the details in `docs/`. CI checks that every documentation link resolves.
- `--version` on every program.

[1.0.0]: https://github.com/thor-51/edge-telemetry-gateway/releases/tag/v1.0.0
[#6]: https://github.com/thor-51/edge-telemetry-gateway/pull/6
[#7]: https://github.com/thor-51/edge-telemetry-gateway/pull/7
[#9]: https://github.com/thor-51/edge-telemetry-gateway/pull/9
[#11]: https://github.com/thor-51/edge-telemetry-gateway/pull/11
[#13]: https://github.com/thor-51/edge-telemetry-gateway/pull/13
[#14]: https://github.com/thor-51/edge-telemetry-gateway/pull/14
[#15]: https://github.com/thor-51/edge-telemetry-gateway/pull/15
[#16]: https://github.com/thor-51/edge-telemetry-gateway/pull/16
[#17]: https://github.com/thor-51/edge-telemetry-gateway/pull/17
[#18]: https://github.com/thor-51/edge-telemetry-gateway/pull/18
[#19]: https://github.com/thor-51/edge-telemetry-gateway/pull/19
[#20]: https://github.com/thor-51/edge-telemetry-gateway/pull/20
[#21]: https://github.com/thor-51/edge-telemetry-gateway/pull/21
[#22]: https://github.com/thor-51/edge-telemetry-gateway/pull/22
[#23]: https://github.com/thor-51/edge-telemetry-gateway/pull/23
[#24]: https://github.com/thor-51/edge-telemetry-gateway/pull/24
[#25]: https://github.com/thor-51/edge-telemetry-gateway/pull/25
[#26]: https://github.com/thor-51/edge-telemetry-gateway/pull/26
[#27]: https://github.com/thor-51/edge-telemetry-gateway/pull/27
[#28]: https://github.com/thor-51/edge-telemetry-gateway/pull/28
