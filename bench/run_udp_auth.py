#!/usr/bin/env python3
"""What authenticating UDP frames costs: the same UDP runs with and without
HMAC-SHA256 on every datagram.

For each rate it reports what the gateway sent and the collector accepted,
the gateway's CPU use (% of one core, from the kernel at exit), and the
collector's rejections (which should be zero). Median of --repeat runs.
Keys come from scripts/make_udp_keys.sh, in a temporary directory.

    python3 bench/run_udp_auth.py --build build --out bench/results-udp-auth-linux-x86_64.json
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

RATES = [("10k/s", 10_000), ("100k/s", 100_000), ("1M/s", 1_000_000), ("unthrottled", 0)]


def run(build: Path, port: int, keys: Path | None, rate: int, duration: float) -> dict:
    col_auth = ["--udp-keys", str(keys / "udp-keys")] if keys else ["--insecure"]
    gw_auth = ["--udp-key", str(keys / "device-1.udpkey")] if keys else ["--insecure"]
    col = subprocess.Popen([str(build / "etg-collector"), "--proto", "udp", "--port", str(port),
                            "--duration", str(duration + 3)] + col_auth,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    time.sleep(0.3)
    gw = subprocess.Popen([str(build / "etg-gateway"), "--proto", "udp", "--port", str(port), "--device-id", "1",
                           "--rate", str(rate), "--duration", str(duration)] + gw_auth,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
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
        "sent_per_s": g["records_sent"] / g["elapsed_s"],
        "accepted_per_s": c["records"] / g["elapsed_s"],
        "accepted_fraction": c["records"] / g["records_sent"] if g["records_sent"] else 0,
        "cpu_pct_of_core": 100 * cpu / g["elapsed_s"],
        "cpu_ns_per_frame": 1e9 * cpu / g["frames_sent"] if g["frames_sent"] else 0,
        "rejected": c.get("udp_auth_failures", 0) + c.get("udp_unknown_device", 0) + c.get("udp_stale", 0),
        "bytes_per_frame": g["bytes_sent"] / g["frames_sent"] if g["frames_sent"] else 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="build")
    ap.add_argument("--duration", type=float, default=4.0)
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--port", type=int, default=22500)
    ap.add_argument("--out", default="bench/results-udp-auth.json")
    args = ap.parse_args()
    build = (ROOT / args.build).resolve()

    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        keys = Path(tmp)
        subprocess.run([str(ROOT / "scripts" / "make_udp_keys.sh"), str(keys), "1"], check=True,
                       stdout=subprocess.DEVNULL)
        port = args.port
        for name, rate in RATES:
            row = {"case": name, "rate_hz": rate}
            for mode, k in (("plain", None), ("hmac", keys)):
                print(f"{name} {mode} ...", file=sys.stderr)
                runs = []
                for _ in range(args.repeat):
                    runs.append(run(build, port, k, rate, args.duration))
                    port += 1
                row[mode] = {key: statistics.median(r[key] for r in runs) for key in runs[0]}
                row[mode]["runs"] = runs
            rows.append(row)

    (ROOT / args.out).write_text(json.dumps({"machine": platform.platform(), "repeat": args.repeat,
                                             "duration_s": args.duration, "rows": rows}, indent=2) + "\n")
    print("| rate | sent (records/s) plain / HMAC | accepted, plain / HMAC | gateway CPU (% of a core) plain / HMAC "
          "| rejected (HMAC) |")
    print("|---|---|---|---|---|")
    for r in rows:
        p, h = r["plain"], r["hmac"]
        print(f"| {r['case']} | {p['sent_per_s']:,.0f} / {h['sent_per_s']:,.0f} "
              f"| {100 * p['accepted_fraction']:.1f}% / {100 * h['accepted_fraction']:.1f}% "
              f"| {p['cpu_pct_of_core']:.1f} / {h['cpu_pct_of_core']:.1f} | {h['rejected']:.0f} |")
    full = rows[2]
    print(f"\nbytes per frame at 1M/s: {full['plain']['bytes_per_frame']:.0f} plain, "
          f"{full['hmac']['bytes_per_frame']:.0f} with HMAC")
    return 0


if __name__ == "__main__":
    sys.exit(main())
