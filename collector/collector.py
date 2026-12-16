#!/usr/bin/env python3
"""Reference collector in Python (standard library only).

It decodes the same wire format as the C++ collector, written independently
from the spec in include/etg/protocol.hpp. CI runs the C++ gateway against
it, which checks that the protocol is what the header says it is, not just
whatever the C++ encoder and decoder happen to agree on.

    python3 collector/collector.py --proto tcp --port 9000 --expect 10000
"""
from __future__ import annotations

import argparse
import json
import selectors
import signal
import socket
import struct
import sys
import time
import zlib

MAGIC = 0x4754
VERSION = 1
HEADER = struct.Struct("<HBBHHIHH")   # magic ver type device session seq count payload_len
RECORD = struct.Struct("<QfHBB")      # timestamp_us value sensor_id kind reserved
HEADER_SIZE, RECORD_SIZE, TRAILER_SIZE = 16, 16, 4
MAX_RECORDS = 64
TYPE_DATA, TYPE_HEARTBEAT, TYPE_ACK = 1, 2, 3
MAGIC_BYTES = struct.pack("<H", MAGIC)

assert HEADER.size == HEADER_SIZE and RECORD.size == RECORD_SIZE


class Stats:
    def __init__(self) -> None:
        self.connections = 0
        self.bytes_received = 0
        self.frames_ok = 0
        self.records = 0
        self.heartbeats = 0
        self.crc_errors = 0
        self.header_errors = 0
        self.duplicate_frames = 0
        self.missing_frames = 0
        self.acks_sent = 0
        self.expected: dict[tuple[int, int], int] = {}
        self.kinds: dict[int, int] = {}

    def on_frame(self, device: int, session: int, seq: int, ftype: int, payload: bytes) -> tuple[int, int]:
        """Records one frame and returns its (device, session) key."""
        key = (device, session)
        if key not in self.expected:
            self.missing_frames += seq
            self.expected[key] = seq + 1
        else:
            exp = self.expected[key]
            diff = (seq - exp) & 0xFFFFFFFF
            if diff == 0:
                self.expected[key] = exp + 1
            elif diff < 0x80000000:
                self.missing_frames += diff
                self.expected[key] = seq + 1
            else:
                self.duplicate_frames += 1
                return key
        if ftype == TYPE_HEARTBEAT:
            self.heartbeats += 1
            return key
        self.frames_ok += 1
        for ts, value, sensor_id, kind, _ in RECORD.iter_unpack(payload):
            self.records += 1
            self.kinds[kind] = self.kinds.get(kind, 0) + 1
        return key


def make_ack(device: int, session: int, next_seq: int) -> bytes:
    """ACK frame: header only, seq = next sequence number expected."""
    head = HEADER.pack(MAGIC, VERSION, TYPE_ACK, device, session, next_seq & 0xFFFFFFFF, 0, 0)
    return head + struct.pack("<I", zlib.crc32(head))


def try_decode(buf: bytes | bytearray, start: int = 0):
    """Returns (status, frame_len, fields). status: ok | need_more | header | crc."""
    avail = len(buf) - start
    if avail < HEADER_SIZE:
        return "need_more", 0, None
    magic, ver, ftype, device, session, seq, count, plen = HEADER.unpack_from(buf, start)
    if magic != MAGIC or ver != VERSION or ftype not in (TYPE_DATA, TYPE_HEARTBEAT):
        return "header", 0, None
    if count > MAX_RECORDS or plen != count * RECORD_SIZE:
        return "header", 0, None
    total = HEADER_SIZE + plen + TRAILER_SIZE
    if avail < total:
        return "need_more", 0, None
    body = bytes(buf[start:start + total - TRAILER_SIZE])
    (crc,) = struct.unpack_from("<I", buf, start + total - TRAILER_SIZE)
    if zlib.crc32(body) != crc:
        return "crc", 0, None
    return "ok", total, (device, session, seq, ftype, body[HEADER_SIZE:])


def drain_stream(buf: bytearray, stats: Stats):
    """Decodes every complete frame in buf, resyncing past corrupt bytes.
    Returns the key of the last frame decoded, or None."""
    pos = 0
    last_key = None
    while True:
        idx = buf.find(MAGIC_BYTES, pos)
        if idx < 0:
            # Keep a trailing 0x54 in case it is the first half of a magic.
            pos = len(buf) - 1 if buf[-1:] == MAGIC_BYTES[:1] else len(buf)
            break
        status, total, fields = try_decode(buf, idx)
        if status == "need_more":
            pos = idx
            break
        if status == "ok":
            last_key = stats.on_frame(*fields)
            pos = idx + total
            continue
        if status == "crc":
            stats.crc_errors += 1
        else:
            stats.header_errors += 1
        pos = idx + 1
    del buf[:pos]
    return last_key


def serve(args: argparse.Namespace) -> Stats:
    stats = Stats()
    stop = False

    def on_signal(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)

    sock_type = socket.SOCK_STREAM if args.proto == "tcp" else socket.SOCK_DGRAM
    srv = socket.socket(socket.AF_INET, sock_type)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if args.proto == "udp":
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
    srv.bind((args.bind, args.port))
    if args.proto == "tcp":
        srv.listen(16)
    srv.setblocking(False)
    print(f"collector.py: listening {args.proto}://{args.bind}:{srv.getsockname()[1]}",
          file=sys.stderr, flush=True)

    sel = selectors.DefaultSelector()
    sel.register(srv, selectors.EVENT_READ, None)
    buffers: dict[socket.socket, bytearray] = {}
    deadline = time.monotonic() + args.duration if args.duration > 0 else None

    while not stop:
        if args.expect and stats.records >= args.expect:
            break
        if deadline and time.monotonic() >= deadline:
            break
        for key, _ in sel.select(timeout=0.05):
            if key.data is None and args.proto == "tcp":
                conn, _ = srv.accept()
                conn.setblocking(False)
                sel.register(conn, selectors.EVENT_READ, "client")
                buffers[conn] = bytearray()
                stats.connections += 1
            elif args.proto == "udp":
                while True:
                    try:
                        dgram = srv.recv(65536)
                    except BlockingIOError:
                        break
                    stats.bytes_received += len(dgram)
                    status, total, fields = try_decode(dgram)
                    if status == "ok" and total == len(dgram):
                        stats.on_frame(*fields)
                    elif status == "crc":
                        stats.crc_errors += 1
                    else:
                        stats.header_errors += 1
            else:
                conn = key.fileobj
                try:
                    data = conn.recv(65536)
                except ConnectionError:
                    data = b""
                if not data:
                    sel.unregister(conn)
                    conn.close()
                    buffers.pop(conn, None)
                    continue
                stats.bytes_received += len(data)
                buffers[conn] += data
                key = drain_stream(buffers[conn], stats)
                if key is not None:
                    try:
                        conn.send(make_ack(*key, stats.expected[key]))
                        stats.acks_sent += 1
                    except (BlockingIOError, ConnectionError):
                        pass  # the next batch carries a newer ACK
    return stats


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--proto", choices=["tcp", "udp"], default="tcp")
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9000)
    p.add_argument("--expect", type=int, default=0, help="exit after N records")
    p.add_argument("--duration", type=float, default=0, help="exit after S seconds")
    args = p.parse_args()

    s = serve(args)
    print(json.dumps({
        "role": "collector.py", "proto": args.proto, "connections": s.connections,
        "bytes_received": s.bytes_received, "frames_ok": s.frames_ok, "records": s.records,
        "heartbeats": s.heartbeats, "crc_errors": s.crc_errors, "header_errors": s.header_errors,
        "duplicate_frames": s.duplicate_frames, "missing_frames": s.missing_frames,
        "acks_sent": s.acks_sent,
        "records_by_kind": {str(k): v for k, v in sorted(s.kinds.items())},
    }), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
