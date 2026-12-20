#!/usr/bin/env python3
"""How the collector scales with the number of connected devices.

For each fleet size N, starts a collector and etg-loadgen with N simulated
devices, each sending at the same rate, and measures the collector side:

  connect_s      time for all N devices to connect (and finish TLS handshakes)
  cpu_pct        collector CPU (user + system, % of one core) while sending
  cpu_us_per_frame   the same, per frame received: flat = scales linearly
  rss_mb         collector resident memory at the end (peak, VmHWM)
  p50/p99 ms     reading latency, sensor sample to collector (end to end)
  lost           records sent minus records received (should be 0)

The collector's CPU is read from /proc/<pid>/stat when every device has
connected and again when sending ends, so connect time doesn't count
towards it. Linux only (it reads /proc).

TLS needs a certificate per device. The script makes them once with
scripts/make_certs.sh into --certs (about 30 ms each) and reuses them.

    python3 bench/run_scale.py --devices 10 100 1000 2000 5000 --tls both \\
        --out bench/results-scale-linux-x86_64.json

With --event-loop poll epoll, both collector event loops are measured with
the same build.

With --total-rate the fleet sends the same total either way, so the cost of
each extra connection shows on its own:

    python3 bench/run_scale.py --devices 10 100 1000 2000 5000 --total-rate 20000 \\
        --out bench/results-scale-fixed-rate-linux-x86_64.json

The load generator runs on the same machine, so on a small machine it
competes with the collector for CPU: compare runs from the same machine.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLK_TCK = os.sysconf("SC_CLK_TCK")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def cpu_s(pid: int) -> float:
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / CLK_TCK  # utime, stime


def rss_mb(pid: int, field: str = "VmHWM") -> float:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith(field + ":"):
            return int(line.split()[1]) / 1024
    return 0.0


def ensure_certs(certs: Path, devices: int) -> None:
    have = certs / f"device-{devices}.key"
    if have.exists() and (certs / "collector.key").exists():
        return
    print(f"making certificates for {devices} devices in {certs} ...", file=sys.stderr)
    t0 = time.time()
    subprocess.run([str(ROOT / "scripts/make_certs.sh"), str(certs)] + [str(i) for i in range(1, devices + 1)],
                   check=True, stdout=subprocess.DEVNULL)
    print(f"  done in {time.time() - t0:.0f} s", file=sys.stderr)


def run_one(build: Path, n: int, tls: bool, certs: Path, rate: float, per_frame: int, duration: float,
            event_loop: str = "auto") -> dict:
    port = free_port()
    sec_col = (["--tls-ca", str(certs / "ca.crt"), "--tls-cert", str(certs / "collector.crt"),
                "--tls-key", str(certs / "collector.key"), "--tls-handshake-timeout-ms", "30000"]
               if tls else ["--insecure"])
    sec_gen = ["--tls-dir", str(certs), "--tls-server-name", "localhost"] if tls else ["--insecure"]
    # Builds from before --event-loop don't know the flag: only pass it when asked.
    loop = [] if event_loop == "auto" else ["--event-loop", event_loop]
    col = subprocess.Popen([str(build / "etg-collector"), "--port", str(port)] + sec_col + loop,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)
    gen = subprocess.Popen([str(build / "etg-loadgen"), "--port", str(port), "--devices", str(n),
                            "--rate", str(rate), "--records-per-frame", str(per_frame),
                            "--duration", str(duration)] + sec_gen,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        connected = json.loads(gen.stdout.readline())
        cpu0, t0 = cpu_s(col.pid), time.monotonic()
        done = json.loads(gen.stdout.readline())
        cpu1, t1 = cpu_s(col.pid), time.monotonic()
        gen.wait(timeout=30)
        time.sleep(0.5)  # let the collector read the last frames
        peak = rss_mb(col.pid)
        col.send_signal(signal.SIGINT)
        out, _ = col.communicate(timeout=30)
        summary = json.loads(out.strip().splitlines()[-1])
    except Exception:
        gen.kill()
        col.kill()
        err = gen.stderr.read() if gen.stderr else ""
        raise RuntimeError(f"run with {n} devices failed: {err.strip()}")

    frames = done["frames_sent"]
    cpu = cpu1 - cpu0
    return {
        "devices": n,
        "tls": tls,
        "event_loop": summary.get("event_loop", "poll"),
        "connected": connected["devices_connected"],
        "connect_failures": connected["connect_failures"],
        "connect_s": round(connected["connect_s"], 3),
        "readings_per_s": round(done["records_sent"] / done["send_s"]),
        "cpu_pct": round(100 * cpu / (t1 - t0), 1),
        "cpu_us_per_frame": round(1e6 * cpu / frames, 2) if frames else None,
        "rss_mb": round(peak, 1),
        "p50_ms": round(summary["latency_us"]["p50"] / 1000, 2),
        "p99_ms": round(summary["latency_us"]["p99"] / 1000, 2),
        "records_sent": done["records_sent"],
        "records_received": summary["records"],
        "lost": done["records_sent"] - summary["records"],
        "missing_frames": summary["missing_frames"],
        "stalled": done["stalled"],
        "disconnects": done["disconnects"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build", type=Path, default=ROOT / "build")
    ap.add_argument("--devices", type=int, nargs="+", default=[10, 100, 1000, 2000, 5000])
    ap.add_argument("--tls", choices=["off", "on", "both"], default="off")
    ap.add_argument("--certs", type=Path, default=Path("/tmp/etg-scale-certs"))
    ap.add_argument("--rate", type=float, default=20, help="readings per second per device (default 20)")
    ap.add_argument("--total-rate", type=float,
                    help="instead of --rate: readings per second for the whole fleet, split across the devices, "
                         "so only the number of connections changes between runs")
    ap.add_argument("--records-per-frame", type=int, default=10)
    ap.add_argument("--duration", type=float, default=10)
    ap.add_argument("--event-loop", nargs="+", default=["auto"],
                    help="collector event loops to compare, e.g. --event-loop poll epoll (default auto)")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    need = 2 * max(args.devices) + 64  # both ends of every connection are on this machine
    if soft < need:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(need, hard), hard))
        if min(need, hard) < need:
            print(f"warning: open file limit {hard} is too low for {max(args.devices)} devices", file=sys.stderr)

    modes = {"off": [False], "on": [True], "both": [False, True]}[args.tls]
    if True in modes:
        ensure_certs(args.certs, max(args.devices))

    rows = []
    hdr = f"{'loop':>6} {'devices':>7} {'tls':>3} {'connect_s':>9} {'readings/s':>10} {'cpu%':>6} {'us/frame':>8} " \
          f"{'rss_mb':>7} {'p50_ms':>7} {'p99_ms':>8} {'lost':>5} {'failed':>6}"
    print(hdr)
    for loop in args.event_loop:
        for tls in modes:
            for n in args.devices:
                rate = args.total_rate / n if args.total_rate else args.rate
                r = run_one(args.build, n, tls, args.certs, rate, args.records_per_frame, args.duration, loop)
                rows.append(r)
                print(f"{r['event_loop']:>6} {r['devices']:>7} {'on' if tls else 'off':>3} {r['connect_s']:>9.3f} {r['readings_per_s']:>10} "
                      f"{r['cpu_pct']:>6.1f} {r['cpu_us_per_frame']:>8.2f} {r['rss_mb']:>7.1f} {r['p50_ms']:>7.2f} "
                      f"{r['p99_ms']:>8.2f} {r['lost']:>5} {r['connect_failures']:>6}", flush=True)

    if args.out:
        result = {
            "machine": {"system": platform.system(), "machine": platform.machine(), "cpus": os.cpu_count()},
            "rate_per_device": None if args.total_rate else args.rate,
            "total_rate": args.total_rate,
            "records_per_frame": args.records_per_frame,
            "duration_s": args.duration,
            "runs": rows,
        }
        args.out.write_text(json.dumps(result, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
