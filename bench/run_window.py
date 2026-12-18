#!/usr/bin/env python3
"""Throughput vs added latency, through etg-chaos-proxy.

With ACKs the gateway may have at most one retransmit window (64 frames of
64 records) unacknowledged, so throughput cannot exceed
    window / round-trip time = 4096 records / (2 x one-way delay).
Running the same sweep with --no-ack shows that the cap comes from the
window, not from TCP itself.

    python3 bench/run_window.py --build build --out bench/results-window-linux-x86_64.json
"""
from __future__ import annotations

import argparse
import json
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WINDOW_RECORDS = 64 * 64


def run(build: Path, port: int, delay_ms: int, ack: bool, duration: float) -> dict:
    col_port, proxy_port = port, port + 1
    col = subprocess.Popen([str(build / "etg-collector"), "--port", str(col_port), "--duration", str(duration + 5)],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(0.3)
    proxy = subprocess.Popen([str(build / "etg-chaos-proxy"), "--listen-port", str(proxy_port),
                              "--upstream-port", str(col_port), "--delay-ms", str(delay_ms)],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(0.3)
    gw = subprocess.run([str(build / "etg-gateway"), "--port", str(proxy_port), "--rate", "0",
                         "--overflow", "block", "--heartbeat-ms", "0", "--duration", str(duration),
                         "--ack" if ack else "--no-ack"],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=True)
    time.sleep(0.5 + 2 * delay_ms / 1000)
    for p in (proxy, col):
        p.terminate()
    proxy.communicate(timeout=10)
    out, _ = col.communicate(timeout=10)
    g = json.loads(gw.stdout.strip().splitlines()[-1])
    c = json.loads(out.strip().splitlines()[-1])
    return {"delay_ms": delay_ms, "ack": ack, "gateway": g, "collector": c,
            "records_per_s": g["records_sent"] / g["elapsed_s"]}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="build")
    ap.add_argument("--duration", type=float, default=3.0)
    ap.add_argument("--port", type=int, default=19700)
    ap.add_argument("--delays", default="1,5,10,25,50")
    ap.add_argument("--out", default="bench/results-window.json")
    args = ap.parse_args()
    build = (ROOT / args.build).resolve()

    rows = []
    port = args.port
    for d in [int(x) for x in args.delays.split(",")]:
        for ack in (True, False):
            print(f"delay {d} ms each way, {'ack' if ack else 'no-ack'} ...", file=sys.stderr)
            rows.append(run(build, port, d, ack, args.duration))
            port += 2

    (ROOT / args.out).write_text(json.dumps({"machine": platform.platform(), "rows": rows}, indent=2) + "\n")
    print("| one-way delay | RTT | window limit (records/s) | with ACKs (records/s) | % of limit | no ACKs (records/s) |")
    print("|---|---|---|---|---|---|")
    for d in sorted({r["delay_ms"] for r in rows}):
        a = next(r for r in rows if r["delay_ms"] == d and r["ack"])
        n = next(r for r in rows if r["delay_ms"] == d and not r["ack"])
        limit = WINDOW_RECORDS / (2 * d / 1000)
        print(f"| {d} ms | {2 * d} ms | {limit:,.0f} | {a['records_per_s']:,.0f} | "
              f"{100 * a['records_per_s'] / limit:.0f}% | {n['records_per_s']:,.0f} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
