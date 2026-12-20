#!/usr/bin/env python3
"""CPU cost of the gateway at fixed data rates: % of one core and CPU
nanoseconds per record. On an edge device this is battery and heat, not
just throughput.

CPU time is the gateway process's user + system time as the kernel reports
it at exit (wait4), all threads included; the collector runs as a separate
process and is not counted. Because it doesn't rely on the gateway's own
JSON, the same script can measure an older build for a before/after
comparison:

    python3 bench/run_cpu.py --build build --repeat 3 --out bench/results-cpu-linux-x86_64.json
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def insecure_flag(build: Path) -> list[str]:
    """--insecure if this build has it. Builds from before secure-by-default
    don't know the flag (and don't need it), and this script is also used to
    measure older builds for before/after comparisons."""
    help_text = subprocess.run([str(build / "etg-gateway"), "--help"], capture_output=True, text=True).stderr
    return ["--insecure"] if "--insecure" in help_text else []


def run(build: Path, port: int, rate: int, duration: float) -> dict:
    plain = insecure_flag(build)
    col = subprocess.Popen([str(build / "etg-collector")] + plain + ["--port", str(port), "--duration", str(duration + 4)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    gw = subprocess.Popen([str(build / "etg-gateway")] + plain + ["--port", str(port), "--rate", str(rate),
                           "--duration", str(duration)],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    out = gw.stdout.read()
    _, status, ru = os.wait4(gw.pid, 0)
    gw.returncode = os.waitstatus_to_exitcode(status)
    col.terminate()
    col.wait(timeout=10)
    if gw.returncode != 0:
        raise RuntimeError(f"gateway exited with {gw.returncode}")
    summary = json.loads(out.strip().splitlines()[-1])
    cpu_s = ru.ru_utime + ru.ru_stime
    sent = summary["records_sent"]
    return {
        "records_per_s": sent / summary["elapsed_s"],
        "cpu_pct_of_core": 100.0 * cpu_s / summary["elapsed_s"],
        "cpu_ns_per_record": 1e9 * cpu_s / sent if sent else None,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", default="build")
    ap.add_argument("--duration", type=float, default=4.0)
    ap.add_argument("--repeat", type=int, default=3, help="runs per rate; the median is reported")
    ap.add_argument("--port", type=int, default=19900)
    ap.add_argument("--rates", default="1,100,1000,10000,100000,1000000,0", help="records/s; 0 = unthrottled")
    ap.add_argument("--out", default="bench/results-cpu.json")
    args = ap.parse_args()
    build = (ROOT / args.build).resolve()

    rows = []
    port = args.port
    for rate in (int(r) for r in args.rates.split(",")):
        print(f"rate {rate}/s ...", file=sys.stderr)
        runs = []
        for _ in range(args.repeat):
            runs.append(run(build, port, rate, args.duration))
            port += 1
        pct = [r["cpu_pct_of_core"] for r in runs]
        rows.append({
            "rate_hz": rate,
            "records_per_s": statistics.median(r["records_per_s"] for r in runs),
            "cpu_pct_of_core": statistics.median(pct),
            "cpu_pct_min": min(pct),
            "cpu_pct_max": max(pct),
            "cpu_ns_per_record": statistics.median(r["cpu_ns_per_record"] or 0 for r in runs),
            "runs": runs,
        })
    (ROOT / args.out).write_text(json.dumps({"machine": platform.platform(), "repeat": args.repeat,
                                             "duration_s": args.duration, "rows": rows}, indent=2) + "\n")

    print(f"| rate (records/s) | sent (records/s) | CPU, % of one core (median of {args.repeat}, range) | CPU per record |")
    print("|---|---|---|---|")
    for r in rows:
        label = f"{r['rate_hz']:,}" if r["rate_hz"] else "unthrottled"
        per = f"{r['cpu_ns_per_record']:,.0f} ns"
        print(f"| {label} | {r['records_per_s']:,.0f} | {r['cpu_pct_of_core']:.1f}% "
              f"({r['cpu_pct_min']:.1f}-{r['cpu_pct_max']:.1f}) | {per} |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
