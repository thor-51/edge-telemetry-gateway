#!/usr/bin/env python3
"""Writes seed inputs for the fuzz targets: valid frames and MQTT packets,
so the fuzzer starts from realistic bytes instead of noise.

    python3 fuzz/make_corpus.py fuzz/corpus
"""
import hashlib
import hmac
import os
import struct
import sys
import zlib

HEADER = struct.Struct("<HBBHHIHH")
RECORD = struct.Struct("<QfHBB")


def frame(seq, n, ftype=1, device=1, session=7):
    payload = b"".join(RECORD.pack(1_000_000 + i, 20.0 + i, 1 + i % 6, 1 + i % 6, 0) for i in range(n))
    head = HEADER.pack(0x4754, 1, ftype, device, session, seq, n, len(payload))
    body = head + payload
    return body + struct.pack("<I", zlib.crc32(body))


def mqtt(ptype, flags, body):
    n, rl = len(body), bytearray()
    while True:
        b, n = n % 128, n // 128
        rl.append(b | (0x80 if n else 0))
        if not n:
            break
    return bytes([ptype << 4 | flags]) + bytes(rl) + body


def mstr(s):
    return struct.pack(">H", len(s)) + s


# Same key and clock as fuzz/fuzz_udp_auth.cpp, so these seeds verify there
# and the fuzzer starts from datagrams whose tag matches.
UDP_KEY = bytes(range(32))
UDP_NOW_MS = 1_800_000_000_000


def sealed(frame_bytes, ts_ms=UDP_NOW_MS, key=UDP_KEY):
    stamped = frame_bytes + struct.pack("<Q", ts_ms)
    return stamped + hmac.new(key, b"etg-udp-v1" + stamped, hashlib.sha256).digest()[:16]


def main(out):
    seeds = {
        "frame": {
            "one_record": frame(0, 1),
            "full": frame(1, 64),
            "heartbeat": frame(2, 0, ftype=2),
            "ack": frame(3, 0, ftype=3),
            "nack": frame(4, 0, ftype=4),
        },
        "stream": {
            # First byte = chunk size - 1 for the stream target.
            "three_frames": bytes([6]) + frame(0, 3) + frame(1, 64) + frame(2, 0, ftype=2),
            "garbage_then_frames": bytes([0]) + b"\x00\x54\x47\x01\xff" + frame(5, 2) + frame(6, 1),
        },
        "mqtt": {
            # First byte = chunk size selector for the MQTT target.
            "connack_puback": bytes([3]) + mqtt(2, 0, b"\x00\x00") + mqtt(4, 0, b"\x00\x0a"),
            "publish_q0": bytes([0]) + mqtt(3, 0, mstr(b"etg/1/telemetry") + b'{"device":1}'),
            "publish_q1_dup": bytes([10]) + mqtt(3, 0x0A, mstr(b"a/b") + b"\x00\x07" + b"payload"),
            "suback_ping": bytes([1]) + mqtt(9, 0, b"\x00\x01\x01") + mqtt(13, 0, b""),
            "big_publish": bytes([63]) + mqtt(3, 2, mstr(b"t") + b"\x00\x01" + b"x" * 300),
        },
        "udp_auth": {
            "signed_one": sealed(frame(0, 1)),
            "signed_full": sealed(frame(1, 64)),
            "signed_heartbeat": sealed(frame(2, 0, ftype=2)),
            "signed_stale": sealed(frame(3, 1), ts_ms=UDP_NOW_MS - 3_600_000),
            "signed_future": sealed(frame(4, 1), ts_ms=UDP_NOW_MS + 60_000),
            "wrong_key": sealed(frame(5, 1), key=bytes(32)),
            "unsigned": frame(6, 4),
        },
    }
    for target, files in seeds.items():
        d = os.path.join(out, target)
        os.makedirs(d, exist_ok=True)
        for name, data in files.items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
    print(f"wrote {sum(len(v) for v in seeds.values())} seeds to {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "fuzz/corpus")
