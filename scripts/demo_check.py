#!/usr/bin/env python3
"""Checks that the Docker demo works, through Prometheus and Grafana's APIs.

Run it after `docker compose up -d --build`:

    python3 scripts/demo_check.py

It waits (up to --timeout seconds) for the system to warm up, then checks
that all three devices are delivering with nothing lost, that device 3
keeps reconnecting through the flaky network, that both attackers are
refused, that readings reach MQTT, that Grafana serves the dashboard, and
that every query on the dashboard returns data. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DASHBOARD = ROOT / "demo" / "grafana" / "dashboards" / "etg.json"


def get_json(url: str):
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.load(r)


class Prom:
    def __init__(self, base: str):
        self.base = base

    def query(self, expr: str) -> list:
        data = get_json(f"{self.base}/api/v1/query?query={urllib.parse.quote(expr)}")
        if data.get("status") != "success":
            raise RuntimeError(f"query failed: {expr}: {data}")
        return data["data"]["result"]

    def scalar(self, expr: str) -> float:
        r = self.query(expr)
        return float(r[0]["value"][1]) if r else float("nan")

    def by(self, expr: str, label: str) -> dict:
        return {s["metric"].get(label, ""): float(s["value"][1]) for s in self.query(expr)}


def checks(prom: Prom, grafana: str) -> list[tuple[str, bool, str]]:
    out = []

    def check(name, ok, detail=""):
        out.append((name, bool(ok), detail))

    rates = prom.by("sum by (device) (rate(etg_device_records_total[30s]))", "device")
    check("devices 1, 2 and 3 are delivering readings",
          all(rates.get(d, 0) > 0 for d in ("1", "2", "3")),
          ", ".join(f"device {d}: {rates.get(d, 0):,.0f}/s" for d in ("1", "2", "3")))
    unexpected = sorted(set(rates) - {"1", "2", "3"})
    check("no other device got data in", not unexpected, f"unexpected: {unexpected}" if unexpected else "")

    lost = prom.scalar("sum(etg_collector_missing_frames_total)")
    check("no readings lost", lost == 0, f"{lost:.0f} frames missing")

    handshakes = prom.scalar("sum(etg_collector_tls_handshakes_total)")
    check("device 3 reconnected through the flaky network", handshakes >= 4,
          f"{handshakes:.0f} TLS handshakes (devices 1 and 2 need 1 each)")

    refused = prom.scalar("sum(etg_collector_tls_handshake_failures_total)")
    check("attackers are refused", refused >= 2, f"{refused:.0f} handshakes refused")

    temps = prom.by('etg_sensor_value{kind="temperature"}', "device")
    check("temperature readings look real", len(temps) >= 3 and all(15 < v < 35 for v in temps.values()),
          ", ".join(f"device {d}: {v:.1f} C" for d, v in sorted(temps.items())))

    mqtt = prom.scalar("sum(rate(etg_mqtt_published_total[30s]))")
    check("readings are forwarded to MQTT", mqtt > 0, f"{mqtt:,.0f} messages/s")

    try:
        health = get_json(f"{grafana}/api/health")
        found = get_json(f"{grafana}/api/search?query={urllib.parse.quote('Edge telemetry gateway')}")
        check("Grafana serves the dashboard", health.get("database") == "ok" and
              any(d.get("uid") == "etg-overview" for d in found), "http://localhost:3000")
    except Exception as e:  # noqa: BLE001 - report, don't crash
        check("Grafana serves the dashboard", False, str(e))

    # Every query on the dashboard, as Grafana would run it.
    dash = json.loads(DASHBOARD.read_text())
    empty = []
    n = 0
    for panel in dash["panels"]:
        for t in panel.get("targets", []):
            n += 1
            expr = t["expr"].replace("$__rate_interval", "30s")
            if not prom.query(expr):
                empty.append(f'{panel["title"]}: {t["expr"]}')
    check(f"all {n} dashboard queries return data", not empty, "; ".join(empty))
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--prometheus", default="http://127.0.0.1:9090")
    ap.add_argument("--grafana", default="http://127.0.0.1:3000")
    ap.add_argument("--timeout", type=float, default=180, help="seconds to wait for everything to pass")
    args = ap.parse_args()
    prom = Prom(args.prometheus)

    deadline = time.monotonic() + args.timeout
    results, last_error = [], ""
    while time.monotonic() < deadline:
        try:
            results = checks(prom, args.grafana)
            if all(ok for _, ok, _ in results):
                break
        except Exception as e:  # noqa: BLE001 - still starting up
            last_error = str(e)
        time.sleep(5)

    if not results:
        print(f"could not reach Prometheus at {args.prometheus}: {last_error}")
        print("is the demo running? docker compose up -d --build")
        return 1
    for name, ok, detail in results:
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))
    failed = sum(not ok for _, ok, _ in results)
    print("demo check passed" if failed == 0 else f"demo check: {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
