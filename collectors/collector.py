#!/usr/bin/env python3
"""GhostHunter log collector (Linux & Windows). Tails files, ships raw lines to POST /api/v1/logs/ingest over HTTPS,
sends host-metric heartbeats. Config via env: SENTINELX_URL, SENTINELX_API_KEY, and --source TYPE=PATH (repeatable).
Needs `requests` (+ optional `psutil` for metrics). A native Windows Event Log reader is NOT implemented: file tails work on Windows; ship events as JSON lines with source_type=windows_event.
Example: SENTINELX_URL=https://sx.example.com SENTINELX_API_KEY=sx_... python collector.py --source linux_auth=/var/log/auth.log --source nginx_access=/var/log/nginx/access.log"""
import argparse
import os
import sys
import time
from pathlib import Path

import requests

URL = os.environ.get("SENTINELX_URL", "").rstrip("/")
KEY = os.environ.get("SENTINELX_API_KEY", "")
H = {"X-API-Key": KEY}
VERIFY = os.environ.get("SENTINELX_CA_BUNDLE") or True  # never disable TLS verification


def post(path, payload, tries=5):
    d = 1.0
    for _ in range(tries):
        try:
            r = requests.post(URL + path, json=payload, headers=H, timeout=10, verify=VERIFY)
            if r.status_code in (200, 202):
                return True
            if r.status_code in (401, 403, 422):
                print(f"[collector] rejected {r.status_code}: {r.text[:200]}", file=sys.stderr)
                return False
            time.sleep(float(r.headers.get("Retry-After", d)))  # 429/503 backpressure
        except requests.RequestException as e:
            print(f"[collector] connection error: {e}", file=sys.stderr)
            time.sleep(d)
        d = min(d * 2, 30)
    return False


class Tail:
    def __init__(self, st, path):
        self.st, self.p = st, Path(path)
        self.f, self.ino = None, None
        self.buf = []

    def read(self):
        try:
            ino = self.p.stat().st_ino
        except OSError:
            return []
        if self.f is None or ino != self.ino:  # first open or rotated
            if self.f:
                self.f.close()
            self.f, self.ino = open(self.p, errors="replace"), ino  # noqa: SIM115
            if self.ino is not None and self.buf == []:
                self.f.seek(0, 2)  # start at end: do not re-ship history
        lines = []
        while len(lines) < 1000 and (ln := self.f.readline()):
            if ln.endswith("\n"):
                lines.append(ln.rstrip("\n")[:8000])
            else:
                self.f.seek(self.f.tell() - len(ln.encode(errors="replace")))
                break
        return lines


def heartbeat(sent):
    try:
        import psutil
        hb = {"cpu": psutil.cpu_percent(), "mem": psutil.virtual_memory().percent, "disk": psutil.disk_usage(os.path.abspath(os.sep)).percent,
              "net_bytes": float(psutil.net_io_counters().bytes_sent + psutil.net_io_counters().bytes_recv), "uptime": time.time() - psutil.boot_time(), "lines_sent": sent}
    except ImportError:
        hb = {"lines_sent": sent}
    post("/api/v1/collector/heartbeat", hb, tries=2)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", action="append", default=[], help="TYPE=PATH, e.g. nginx_access=/var/log/nginx/access.log")
    ap.add_argument("--interval", type=float, default=2.0)
    a = ap.parse_args()
    if not URL or not KEY:
        sys.exit("Set SENTINELX_URL and SENTINELX_API_KEY")
    if URL.startswith("http://") and "localhost" not in URL and "127.0.0.1" not in URL:
        sys.exit("Refusing to send logs over plain HTTP; use https://")
    tails = [Tail(*s.split("=", 1)) for s in a.source]
    sent, last_hb = 0, 0.0
    while True:
        for t in tails:
            lines = t.read()
            if lines and post("/api/v1/logs/ingest", {"source_type": t.st, "entries": [{"raw": ln} for ln in lines]}):
                sent += len(lines)
        if time.time() - last_hb > 30:
            heartbeat(sent)
            last_hb = time.time()
        time.sleep(a.interval)


if __name__ == "__main__":
    main()
