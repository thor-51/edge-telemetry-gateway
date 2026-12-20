# Threat model

This document lists what an attacker could try against the gateway and collector, what stops each attempt, and which test shows that it does. It also lists what is **not** protected yet, and what closing each gap would take.

The evidence column names real tests, like `TlsRejects.ExpiredDeviceCertificate`. `scripts/check_threat_model.py` runs in CI and fails if any test named here no longer exists, so a renamed or deleted test can't leave this document pointing at nothing.

## The system

```
 sensors ─▶ gateway ──── TCP (mutual TLS 1.3) ────▶ collector ──▶ MQTT broker
            (device)  ── UDP (HMAC-SHA256 tag) ──▶            ──▶ JSON summary
                      ◀── ACK / NACK (TCP only) ──
```

- **Gateway** (one per device): batches readings into frames and sends them to the collector. Over TCP it keeps unacknowledged frames and resends them; over UDP it sends and forgets. It accepts nothing from the network except ACKs and NACKs, which only affect which frames it resends.
- **Collector**: receives frames from many devices, checks them, removes duplicates, records sequence gaps, and optionally forwards readings to an MQTT broker.
- **Secure by default.** The gateway, the collector and the Python collector refuse to start without credentials (TLS certificates, or UDP keys) unless `--insecure` is given, and print a warning when it is. Everything below assumes credentials are configured, except where a row says "with `--insecure`".

## What is being protected

| asset | why it matters |
|---|---|
| Integrity of the telemetry | Readings drive decisions. Forged or altered data is worse than missing data. |
| Device identity | Data must be attributable to the device that actually produced it. |
| Completeness | Over TCP, the design promise is that every reading arrives exactly once. |
| Confidentiality of the telemetry | Readings may reveal what a site is doing. |
| Keys and certificates | Whoever holds a device's key can speak as that device. Whoever holds the CA key can create devices. |
| Collector availability | One collector serves the whole fleet. |

## Who the attacker is

| | attacker | can |
|---|---|---|
| **A1** | On the network path (a compromised router, a rogue Wi-Fi access point) | Read, drop, change, inject, delay and replay any packet in either direction. |
| **A2** | Off the path, but able to reach the collector's ports | Send any packets to the collector, but not see or change other traffic. |
| **A3** | Holds one device's credentials (a stolen or compromised device) | Everything that device can do, using its key or certificate. |
| **A4** | Another, unprivileged user on the gateway's or collector's machine | Read files that other users can read. |

**Out of scope:** root on either machine, the CA's private key, physical attacks on the hardware (reading keys out of memory or flash), and bugs in OpenSSL itself.

**Assumptions the protections rely on:**
- The CA key is kept off the collector and the devices, and is used only to issue certificates.
- For replay protection on UDP across collector restarts, device clocks stay within 5 s of the collector's (`--udp-max-skew-ms`), for example through NTP.
- Key files stay private (both programs enforce `chmod 600`).

## Threats, defences and evidence

**Status:** ✅ prevented and tested · ⚠️ partly covered · ❌ open, see [open gaps](#open-gaps).

### Spoofing

| # | attack | by | defence | status | evidence |
|---|---|---|---|---|---|
| S1 | Send data to the collector with no credentials | A1, A2 | TCP: a client certificate from the fleet CA is required by the TLS handshake. UDP: every datagram needs a valid tag from a known device's key. | ✅ | `TlsRejects.ClientWithoutCertificate`, `TlsRejects.GatewayCertificateFromAnotherCa`, `TlsRejects.PlaintextGatewayToTlsCollector`, `UdpAuthEndToEnd.UnauthenticatedAndWrongKeyGatewaysGetNothingIn` |
| S2 | A device sends data as a different device | A3 | TCP: the device id comes from the certificate (`etg-device-<id>`), and frames claiming another id close the connection. UDP: the key is chosen by the frame's device id, which the tag covers. | ✅ | `TlsRejects.DeviceSendingAsAnotherDevice`, `UdpAuth.ADeviceCanOnlySendAsItself` |
| S3 | Use an expired certificate, or one that names no device | A3 | Certificate validity is checked; the CN must be exactly `etg-device-<0-65535>`. | ✅ | `TlsRejects.ExpiredDeviceCertificate`, `TlsRejects.CertificateWithoutDeviceId`, `Tls.DeviceIdComesFromTheCertificateCommonName` |
| S4 | Run a fake collector to collect data and acknowledge it, so the gateway discards it | A1 | The gateway checks the collector's certificate against the CA and against the address it dialled. Certificates are limited to their role, so a stolen device certificate can't act as a collector. | ✅ | `TlsRejects.CollectorCertificateFromAnotherCa`, `TlsRejects.CollectorCertificateForAnotherAddress`, `TlsRejects.DeviceCertificateCannotImpersonateTheCollector` |
| S5 | A device that holds no key or certificate for any device the collector knows | A2 | Unknown devices are rejected before any HMAC is computed. | ✅ | `UdpAuthEndToEnd.UnauthenticatedAndWrongKeyGatewaysGetNothingIn` |

### Tampering

| # | attack | by | defence | status | evidence |
|---|---|---|---|---|---|
| T1 | Change readings in transit (TCP) | A1 | TLS 1.3 authenticates every record (AEAD). A changed record ends the connection; the gateway reconnects and resends from its window. | ⚠️ | Provided by OpenSSL, not tested separately here. Resend after a broken connection: `TlsChaos.RepeatedResetsLoseNothing` |
| T2 | Change readings in transit (UDP), even fixing up the CRC | A1 | The tag covers the header, records, CRC and timestamp, and is compared in constant time. | ✅ | `UdpAuth.EverySingleBitFlipIsRejected`, `UdpAuth.TruncatedOrExtendedDatagramsAreRejected`, `UdpAuthEndToEnd.AlteredRecordingsAreRejected`, `UdpAuth.TagIsTruncatedHmacSha256OverLabelFrameAndTimestamp` |
| T3 | Forge an ACK so the gateway discards frames that never arrived | A1 | Under TLS, ACKs travel inside the authenticated connection, so only the real collector can produce one. ACKs for another device or session are ignored. | ⚠️ TLS, ❌ with `--insecure` | Follows from T1 and S4; no separate test. With `--insecure`, anyone on the path can do it. |
| T4 | Accidental damage (bit flips, truncation) | — | CRC-32 on every frame; over TCP, a NACK gets an intact copy resent; over UDP with keys, the tag catches it first. | ✅ | `Protocol.EverySingleBitFlipIsRejected`, `EndToEnd.TcpCorruptFramesAreRecoveredByNack`, `TlsEndToEnd.CorruptedFramesAreRecoveredByNack`, `UdpAuthEndToEnd.DamageInTransitIsCaughtByTheTag` |

### Replay

| # | attack | by | defence | status | evidence |
|---|---|---|---|---|---|
| R1 | Record real UDP datagrams and send them again to the same collector | A1 | Per-session sequence tracking drops anything already accepted. | ✅ | `UdpAuthEndToEnd.RecordedDatagramsCannotBeReplayed` |
| R2 | Replay recorded UDP datagrams after the collector restarts and has forgotten its sequence state | A1 | The authenticated timestamp: frames older than 30 s, from before the collector started, or too far in the future are rejected. | ✅ with synced clocks | `UdpAuthEndToEnd.RecordedDatagramsCannotBeReplayed`, `UdpAuth.TimeWindowRejectsOldFutureAndPreStartFrames` |
| R3 | Replay a recorded TCP session | A1 | Every TLS connection derives fresh keys in its handshake, so a recording is useless against a new one; within a connection, TLS record sequence numbers prevent replay. | ⚠️ | Provided by TLS 1.3 (OpenSSL), not tested separately here. |

### Information disclosure

| # | attack | by | defence | status | evidence |
|---|---|---|---|---|---|
| I1 | Read telemetry on the wire (TCP), or force an older, weaker TLS version | A1 | TLS 1.3 encryption, and nothing older is accepted. | ✅ | `TlsEndToEnd.DeliversEveryRecordExactlyOnce`, `TlsRejects.ClientLimitedToTls12` |
| I2 | Read telemetry on the wire (UDP) | A1 | None: UDP datagrams are authenticated but **not encrypted**. | ❌ | [Gap G3](#open-gaps) |
| I3 | Read another user's private keys on a shared machine | A4 | Both programs refuse a key file that other users can read or write (UDP keys and TLS private keys), and the key scripts create them with mode 600. | ✅ | `UdpAuthKeys.RefusesBadFilesWithAReason`, `Tls.RefusesAPrivateKeyOthersCanRead` |
| I4 | Learn a valid tag byte by byte from how long the check takes | A2 | Tags are compared with `CRYPTO_memcmp`, which takes the same time whatever matches. | ⚠️ | Code review (`src/udp_auth.cpp`); timing is not measured by a test. |
| I5 | Read device ids and live readings from the metrics endpoint | A2 | It binds to `127.0.0.1` unless `--metrics-bind` says otherwise. It has no authentication of its own. | ⚠️ | Default bind in `src/collector_main.cpp`; [G10](#open-gaps) |

### Denial of service

| # | attack | by | defence | status | evidence |
|---|---|---|---|---|---|
| D1 | Crash or hang a parser with malformed bytes | A2 | Every parser of network bytes is fuzzed with ASan and UBSan (`fuzz_frame`, `fuzz_stream`, `fuzz_mqtt`, `fuzz_udp_auth`), and the stream decoder resynchronises after garbage. | ✅ | `StreamDecoder.SurvivesRandomNoiseWithoutFalseFrames`, `StreamDecoder.FakeHeaderAtEndOfStreamDoesNotHideRealFrames`, `MqttCodec.ReaderEnforcesFixedHeaderRules`, plus the fuzz job on every PR |
| D2 | Open connections that never finish the TLS handshake, to block other devices | A2 | Handshakes run non-blocking in the collector's poll loop, and unfinished ones are dropped after 5 s. | ✅ | `TlsCollector.SilentConnectionsTimeOutWithoutBlockingOthers` |
| D3 | Take the MQTT broker down to stall the collector | A2 | The bridge's queue is bounded and never blocks the collector: when full, messages are dropped and counted. | ✅ | `MqttBridge.DeadBrokerNeverStallsTheCollector` |
| D4 | Fill the collector's memory with out-of-order frames | A3 | Each session's buffer of early frames is capped (`max_ahead`). | ⚠️ | Bounded in code (`src/collector.cpp`); no test targets the cap directly. |
| D5 | Fill the collector's memory by inventing sessions | A2 with `--insecure`, A3 | Sessions silent for 10 minutes are freed (a connected gateway heartbeats every second, so only abandoned sessions go idle), and live sessions are capped (`--max-sessions`, default 262,144): frames that would open one more are dropped and counted. Evicted sessions leave a small record so they can resume, and those records are capped too, oldest dropped first. With TLS or UDP keys only real devices can create sessions. With `--insecure`, anyone can fill the cap, which then refuses new sessions from real devices until old ones go idle: memory stays bounded, availability is G5's problem. | ✅ (memory) | `Sessions.IdleSessionIsFreedAndItsDeviceStaysListed`, `Sessions.NewSessionsBeyondTheCapAreRefused`, `Sessions.OldestEvictedSessionsAreForgottenFirst` |
| D6 | Exhaust the collector's CPU or file descriptors with handshakes, connections or datagrams | A2 | Nothing gets through, but the work is still done: there's no limit on connections and no per-source rate limit. Unknown UDP devices are rejected before any HMAC work. Idle connections no longer slow the collector down for everyone (the event loop's cost follows ready sockets, not open ones), but each still holds a file descriptor and its buffers. | ❌ | [Gap G5](#open-gaps) |
| D7 | Drop or delay traffic | A1 | Can't be prevented. Over TCP, nothing is lost: the gateway buffers and resends after reconnecting. Over UDP, losses show up as counted sequence gaps. | ✅ (detected) | `TlsChaos.RepeatedResetsLoseNothing`, `Chaos.AcksDeliverEveryRecordExactlyOnceDespiteRepeatedResets`, `Chaos.UdpLossOnThePathShowsUpAsSequenceGaps` |
| D8 | Tie up the metrics endpoint, or slow the collector by scraping it nonstop | A2 | The server has its own thread and drops a client that doesn't send its request within 2 s. Output is rendered at most once a second and cached, so nonstop scraping costs the collector one snapshot per second. | ✅ | `MetricsHttp.SilentClientIsDroppedAndOthersAreServed`, `MetricsHttp.ScrapingInATightLoopRendersAtMostOncePerInterval` |
| D9 | Make a gateway reconnect as fast as it can, by accepting its connections and hanging up | A1, A2 | Only ACK progress resets the gateway's reconnect backoff; a connection lost before anything was acknowledged waits out the backoff (doubling to 5 s). | ✅ | `EndToEnd.PeerThatKeepsHangingUpGetsBackoffNotAReconnectStorm` |

### Elevation of privilege

The gateway accepts no commands from the network (only ACKs and NACKs, which can only cause resends of its own frames), and the collector never executes anything derived from received data. Neither program has a configuration or control channel over the network. There is nothing to elevate to.

## The Docker demo

`compose.yaml` runs the whole system on one machine, with these choices made for a demo rather than a deployment:

- Ports (Grafana, Prometheus, metrics) are published on `127.0.0.1` only.
- Grafana lets anyone who can reach it view the dashboard without logging in.
- The MQTT broker accepts anonymous plaintext connections, and is reachable only inside the compose network ([G7](#open-gaps)).
- The CA's private key is created inside the certificates volume, next to the certificates it signs. In a deployment it would stay offline.
- Two attacker containers (`intruder`, `rogue`) run on purpose, to show that refusals work; `scripts/demo_check.py` checks that they are refused.

## Open gaps

| # | gap | risk | what closing it would take |
|---|---|---|---|
| G1 | ~~Plaintext was the default.~~ **Fixed:** the programs refuse to start without credentials unless `--insecure` is given (see [below](#fixed-while-writing-this)). | — | — |
| G2 | **No certificate revocation.** A stolen device's certificate stays valid until it expires. | Medium | Load a CRL and set `X509_V_FLAG_CRL_CHECK`, plus a test with a revoked certificate. Until then, issue short-lived certificates. |
| G3 | **UDP is not encrypted** (I2). | Medium, depends on the data | Switch from HMAC to an AEAD cipher (AES-GCM or ChaCha20-Poly1305). The care is in the nonce: never reuse one with the same key, for example a random 64-bit value per session plus the frame's sequence number. Or use TCP with TLS when the readings are sensitive. |
| G4 | **UDP replay across a restart depends on clocks.** An attacker who can shift the collector's clock (for example by spoofing NTP) widens the replay window. | Low to medium | Authenticated time (NTS), or persist the per-session sequence state so a restart doesn't forget it. |
| G5 | **No limit on connections and no rate limiting** (D6). | Medium | A cap on concurrent connections and handshakes per source address, and on datagrams per source. A firewall in front of the collector covers much of this today. |
| G6 | ~~Session state was never evicted (D5).~~ **Fixed:** idle sessions are freed and live sessions are capped (see [below](#fixed-while-writing-this)). | — | — |
| G7 | **The Python collector and the MQTT bridge speak plaintext.** The Python collector only runs with `--insecure`. | Medium | MQTT over TLS with client certificates or credentials, and TLS in `collector/collector.py` (Python's `ssl` module). |
| G8 | **Keys never change.** No rotation for UDP keys, and no tooling to renew certificates. | Low to medium | Key ids in the trailer so old and new keys overlap during a rotation, and a renewal script. |
| G9 | **TLS tampering and replay are trusted to OpenSSL** (T1, R3, and through them T3). | Low | A test that flips a byte inside a TLS record through the chaos proxy and checks that the connection is dropped and the data resent. |
| G10 | **The metrics endpoint has no authentication** (I5). Anyone who can reach it can read device ids and live readings. | Low on `127.0.0.1`, medium if exposed | TLS with client certificates on the metrics port, as for devices, or a reverse proxy with authentication in front of it. Until then, keep it on loopback or a private network. |

## Fixed while writing this

- **Session state was never freed (G6).** Every gateway restart picks a new session id, so even an honest fleet left one session behind per restart, forever, and with `--insecure` anyone could invent sessions until the collector ran out of memory. Now a session silent for `--session-idle-timeout-s` (default 600) is freed; any gap still open in it is counted as missing at that point, so totals don't change. Freeing state must not create false alarms or reopen replays, so:
  - A gateway that returns after a long outage with the same session continues where it was, because a small record of each evicted session is kept (capped, oldest first). Without it, its next frame would look like a new session and every earlier frame would be reported missing (`Sessions.ASessionThatComesBackContinuesWhereItWas`, `Sessions.GapsOpenAtEvictionAreCountedOnce`).
  - A connected gateway is never evicted, because its heartbeats keep the session alive (`Sessions.AConnectedGatewayIsNeverEvicted`).
  - With UDP keys, the collector refuses a timeout shorter than the replay window (max age + max skew), so an evicted session's recorded datagrams are already too old to be accepted, even if its record has been dropped (`Sessions.UdpKeysNeedATimeoutLongerThanTheReplayWindow`).
  Each of these tests fails when its protection is removed.
- **A reconnecting fleet overflowed the collector's listen queue.** It was not an attack, but it had the effect of one: the backlog was 16, so when more devices connected at once (after a restart or an outage) the kernel dropped their SYNs and they retried 1, 2, 4… s later. With TLS, 212 of 1000 devices were still not connected after 60 s. The backlog is now 4096 (capped by the kernel), and the loop accepts everything waiting each round (`Collector.ListenQueueHoldsAReconnectBurst`; measurements in the README's scaling section). Exhausting connections on purpose is still possible: see D6 and [G5](#open-gaps).
- **TLS private keys had no permission check**, while UDP keys did. Both programs now refuse a TLS private key that other users can read or write (`Tls.RefusesAPrivateKeyOthersCanRead`).
- **Plaintext was the default (G1).** It was the gap with the widest reach: forged data, forged ACKs (T3) and unbounded state (D5) were all one missing flag away. Now the gateway, the collector and the Python collector refuse to start without credentials unless `--insecure` says that is intended, and `--insecure` together with credentials is an error, so a configuration can't be ambiguous. Checked through the real programs by step 6 of `scripts/tls_smoke_test.sh`, which runs in CI.
