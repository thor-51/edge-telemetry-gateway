#!/usr/bin/env python3
"""End-to-end benchmark: runs etg-collector and etg-gateway on this host and
reports throughput, latency and gateway memory. Writes bench/results.json and
prints a Markdown table you can paste into the README.

    python3 bench/run_bench.py --build build

Latency is sample time -> collector receive time, measured with the shared
monotonic clock, so both processes must run on the same machine.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run_pair(build: Path, proto: str, port: int, gw_args: list[str], duration: float) -> tuple[dict, dict]:
    col = subprocess.Popen(
        [str(build / "etg-collector"), "--insecure", "--proto", proto, "--port", str(port), "--duration", str(duration + 3)],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(0.3)
    gw = subprocess.run(
        [str(build / "etg-gateway"), "--insecure", "--proto", proto, "--port", str(port), "--duration", str(duration),
         "--heartbeat-ms", "0", *gw_args],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, check=True)
    time.sleep(0.5)
    col.terminate()
    out, _ = col.communicate(timeout=10)
    return json.loads(gw.stdout.strip().splitlines()[-1]), json.loads(out.strip().splitlines()[-1])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="build")
    ap.add_argument("--duration", type=float, default=5.0)
    ap.add_argument("--port", type=int, default=19500)
    ap.add_argument("--out", default="bench/results.json", help="where to write the JSON results")
    args = ap.parse_args()
    build = (ROOT / args.build).resolve()

    machine = {
        "cpu": platform.processor() or platform.machine(),
        "arch": platform.machine(),
        "cores": os.cpu_count(),
        "os": f"{platform.system()} {platform.release()}",
    }
    if platform.system() == "Darwin":
        try:
            machine["cpu"] = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"],
                                            stdout=subprocess.PIPE, text=True).stdout.strip()
        except OSError:
            pass
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                machine["cpu"] = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass

    print("ring buffer microbenchmark ...", file=sys.stderr)
    ring = subprocess.run([str(build / "bench_ring"), "20000000", "7"], stdout=subprocess.PIPE,
                          text=True, check=True).stdout

    cases = [
        ("tcp_max", "tcp", ["--rate", "0", "--overflow", "block"]),
        ("udp_max", "udp", ["--rate", "0", "--overflow", "block"]),
        ("udp_1M", "udp", ["--rate", "1000000", "--overflow", "block"]),
        ("tcp_10k_flush2ms", "tcp", ["--rate", "10000", "--flush-us", "2000"]),
        ("tcp_10k_flush200us", "tcp", ["--rate", "10000", "--flush-us", "200"]),
        ("tcp_100k_flush2ms", "tcp", ["--rate", "100000", "--flush-us", "2000"]),
    ]
    results = {"machine": machine, "duration_s": args.duration, "ring_bench": ring, "cases": {}}
    for i, (name, proto, extra) in enumerate(cases):
        print(f"{name} ...", file=sys.stderr)
        g, c = run_pair(build, proto, args.port + i, extra, args.duration)
        results["cases"][name] = {"gateway": g, "collector": c}

    (ROOT / args.out).write_text(json.dumps(results, indent=2) + "\n")

    print(f"Machine: {machine['cpu']}, {machine['cores']} cores, {machine['os']}\n")
    print("```\n" + ring.strip() + "\n```\n")
    print("| case | records/s (gateway sent) | records/s (collector) | frames lost | crc errors "
          "| latency p50 / p99 / p99.9 (us) | overflow drops | gateway peak RSS / anon RSS |")
    print("|---|---|---|---|---|---|---|---|")
    for name, r in results["cases"].items():
        g, c = r["gateway"], r["collector"]
        lat = c["latency_us"]
        print(f"| {name} | {g['records_sent'] / g['elapsed_s']:,.0f} | {c['records_per_s']:,.0f} "
              f"| {c['missing_frames']} | {c['crc_errors']} "
              f"| {lat['p50']} / {lat['p99']} / {lat['p999']} | {g['dropped_overflow']} "
              f"| {g['max_rss_kib'] / 1024:.1f} / {g['anon_rss_kib'] / 1024:.2f} MiB |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
