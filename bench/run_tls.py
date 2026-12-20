#!/usr/bin/env python3
"""What mutual TLS costs: the same runs with and without TLS.

For each mode (plaintext, TLS) it measures unthrottled throughput, the
gateway's CPU use at fixed rates, end-to-end latency, the TLS handshake time
and the gateway's memory. Every figure is the median of --repeat runs.
Certificates come from scripts/make_certs.sh, in a temporary directory.

    python3 bench/run_tls.py --build build --out bench/results-tls-linux-x86_64.json
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(build: Path, port: int, certs: Path | None, gw_args: list[str], duration: float) -> dict:
    tls_col, tls_gw = ["--insecure"], ["--insecure"]
    if certs is not None:
        tls_col = ["--tls-ca", str(certs / "ca.crt"), "--tls-cert", str(certs / "collector.crt"),
                   "--tls-key", str(certs / "collector.key")]
        tls_gw = ["--device-id", "1", "--tls-ca", str(certs / "ca.crt"), "--tls-cert",
                  str(certs / "device-1.crt"), "--tls-key", str(certs / "device-1.key")]
    col = subprocess.Popen([str(build / "etg-collector"), "--port", str(port), "--duration", str(duration + 4)]
                           + tls_col, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(0.3)
    gw = subprocess.Popen([str(build / "etg-gateway"), "--port", str(port), "--duration", str(duration)]
                          + tls_gw + gw_args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    out = gw.stdout.read()
    _, status, ru = os.wait4(gw.pid, 0)
    col.terminate()
    col_out, _ = col.communicate(timeout=10)
    if os.waitstatus_to_exitcode(status) != 0:
        raise RuntimeError("gateway failed")
    g = json.loads(out.strip().splitlines()[-1])
    c = json.loads(col_out.strip().splitlines()[0])
    cpu = ru.ru_utime + ru.ru_stime
    return {
        "records_per_s": g["records_sent"] / g["elapsed_s"],
        "cpu_pct_of_core": 100 * cpu / g["elapsed_s"],
        "latency_p50_us": c["latency_us"]["p50"],
        "latency_p99_us": c["latency_us"]["p99"],
        "handshake_us": g.get("tls_handshake_us_mean", 0),
        "max_rss_kib": g["max_rss_kib"],
        "anon_rss_kib": g["anon_rss_kib"],
        "records_received": c["records"],
        "records_sent": g["records_sent"],
    }


CASES = [
    # name, gateway args
    ("unthrottled", ["--rate", "0", "--overflow", "block"]),
    ("1k/s", ["--rate", "1000"]),
    ("10k/s", ["--rate", "10000"]),
    ("100k/s", ["--rate", "100000"]),
    ("1M/s", ["--rate", "1000000"]),
]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="build")
    ap.add_argument("--duration", type=float, default=4.0)
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--port", type=int, default=21500)
    ap.add_argument("--out", default="bench/results-tls.json")
    args = ap.parse_args()
    build = (ROOT / args.build).resolve()

    with tempfile.TemporaryDirectory() as tmp:
        certs = Path(tmp)
        subprocess.run([str(ROOT / "scripts" / "make_certs.sh"), str(certs), "1"], check=True,
                       stdout=subprocess.DEVNULL)
        port = args.port
        rows = []
        for name, gw_args in CASES:
            row = {"case": name}
            for mode, c in (("plain", None), ("tls", certs)):
                print(f"{name} {mode} ...", file=sys.stderr)
                runs = []
                for _ in range(args.repeat):
                    runs.append(run(build, port, c, gw_args, args.duration))
                    port += 1
                for r in runs:
                    if r["records_received"] < r["records_sent"]:
                        raise RuntimeError(f"{name} {mode}: records lost")
                row[mode] = {k: statistics.median(r[k] for r in runs) for k in runs[0]}
                row[mode]["runs"] = runs
            rows.append(row)

        # Handshake time on its own: many short connections.
        hs = []
        for _ in range(args.repeat * 10):
            hs.append(run(build, port, certs, ["--rate", "100", "--count", "1"], 0.5)["handshake_us"])
            port += 1

    (ROOT / args.out).write_text(json.dumps({"machine": platform.platform(), "repeat": args.repeat,
                                             "duration_s": args.duration, "rows": rows,
                                             "handshake_us": sorted(hs)}, indent=2) + "\n")

    print(f"| rate | throughput plain / TLS | CPU plain / TLS (% of a core) | latency p50 plain / TLS (µs) "
          f"| p99 plain / TLS (µs) |")
    print("|---|---|---|---|---|")
    for r in rows:
        p, t = r["plain"], r["tls"]
        print(f"| {r['case']} | {p['records_per_s']:,.0f} / {t['records_per_s']:,.0f} "
              f"| {p['cpu_pct_of_core']:.1f} / {t['cpu_pct_of_core']:.1f} "
              f"| {p['latency_p50_us']:,.0f} / {t['latency_p50_us']:,.0f} "
              f"| {p['latency_p99_us']:,.0f} / {t['latency_p99_us']:,.0f} |")
    m = rows[0]
    print(f"\nhandshake: median {statistics.median(hs) / 1000:.2f} ms, "
          f"max {max(hs) / 1000:.2f} ms over {len(hs)} connections")
    print(f"gateway memory (unthrottled): peak RSS {m['plain']['max_rss_kib'] / 1024:.1f} / "
          f"{m['tls']['max_rss_kib'] / 1024:.1f} MiB, anon RSS {m['plain']['anon_rss_kib'] / 1024:.2f} / "
          f"{m['tls']['anon_rss_kib'] / 1024:.2f} MiB (plain / TLS)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
