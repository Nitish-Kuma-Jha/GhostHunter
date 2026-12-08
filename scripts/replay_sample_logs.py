#!/usr/bin/env python3
"""Replay data/sample_logs through the REAL ingest API. Usage:
python scripts/replay_sample_logs.py --url http://localhost:8000 --key sx_...   (key from Servers -> Register server)"""

import argparse
from pathlib import Path

import requests

ap = argparse.ArgumentParser()
ap.add_argument("--url", default="http://localhost:8000")
ap.add_argument("--key", required=True)
ap.add_argument("--dir", default=str(Path(__file__).resolve().parents[1] / "data" / "sample_logs"))
a = ap.parse_args()
FILES = {"nginx_access.log": "nginx_access", "auth.log": "linux_auth", "app.log": "application", "windows_events.jsonl": "windows_event", "custom.csv": "csv"}
for fn, st in FILES.items():
    lines = (Path(a.dir) / fn).read_text().splitlines()
    header = None
    if st == "csv":
        header, lines = lines[0].split(","), lines[1:]
    for i in range(0, len(lines), 500):
        r = requests.post(
            f"{a.url}/api/v1/logs/ingest",
            headers={"X-API-Key": a.key},
            timeout=30,
            json={"source_type": st, "header": header, "entries": [{"raw": ln} for ln in lines[i : i + 500]]},
        )
        r.raise_for_status()
    print(f"sent {len(lines):5d} lines  {fn} -> {st}")
