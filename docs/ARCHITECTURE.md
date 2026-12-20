# Architecture and wire protocol

How the gateway and the collector are built: threads, buffers, reliability, and the bytes on the wire. Back to the [README](../README.md).

## Architecture

![System overview](images/architecture.svg)

### Inside the gateway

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

**Threads and ownership.** The producer is the only writer of the ring's head and the sender is the only writer of its tail. Each index sits on its own 64-byte cache line, next to that side's cached copy of the other index, so the threads don't false-share. They synchronize with one acquire/release pair per operation and no locks. When the sender has nothing to do it sleeps in `poll()` until there's a reason to wake (see [CPU cost](BENCHMARKS.md#cpu-cost-sleep-until-there-is-work)) instead of polling the ring. All of the sender's working memory (the batch and the frame buffer) is fixed-size `std::array` on its own stack.

**Backpressure.** If the link is slow or down, the sender stops draining and the ring fills. The producer then applies `--overflow`: `drop` keeps sampling and counts what was lost, and `block` slows sampling to the link's pace. Both cases are tested with the link down.

**Reliability.** TCP alone doesn't guarantee delivery to the application: when a collector dies, data already accepted by the kernel on either side is lost. So the collector sends back cumulative **ACKs**: small frames saying "I have everything before seq N". The gateway keeps every sent frame in a **retransmit window** until it is acknowledged. The window is 64 frames (about 66 KiB) by default, settable with `--window-frames` up to 4,096. Its memory is allocated once at startup and never on the send path.

- **Reconnects.** When the connection breaks, the gateway reconnects with exponential backoff and ±20% jitter (100 ms up to 5 s), then resends everything still unacknowledged, in order. Only an ACK resets the backoff: a send that succeeds has only reached the local socket buffer. Before this was fixed, a peer that accepted connections and then hung up (a TLS collector seeing plaintext, say) got 111 reconnects in 2 s instead of about 13; a test now holds it to the schedule.
- **Duplicates.** The collector drops duplicates by `(device_id, session_id, seq)`.
- **Corrupt frames.** A frame rejected by the CRC shows up as a sequence gap when the next frame arrives. The collector keeps its cumulative ACK at the gap and sends a **NACK** for that sequence number, and the gateway resends just that frame from its window. Frames after the gap are processed immediately. If more than 16,384 frames (four times the largest window) pile up past an unfilled gap, for example with a gateway running `--no-ack`, the collector gives up on it, so its memory stays bounded.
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
