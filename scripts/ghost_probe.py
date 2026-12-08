#!/usr/bin/env python3
"""Run from a THIRD location (cron/uptime monitor). Exit 0 if Ghost answers /health and its chain verifies; non-zero otherwise.
Usage: GHOST_URL=https://ghost.example.com:9443 GHOST_ADMIN_TOKEN=... python ghost_probe.py"""

import json
import os
import sys
import urllib.request

u, t = os.environ["GHOST_URL"].rstrip("/"), os.environ["GHOST_ADMIN_TOKEN"]
try:
    urllib.request.urlopen(u + "/health", timeout=5).read()  # noqa: S310
    r = json.loads(urllib.request.urlopen(urllib.request.Request(u + "/v1/verify", headers={"Authorization": "Bearer " + t}), timeout=60).read())  # noqa: S310
except Exception as e:  # noqa: BLE001
    print(f"GHOST PROBE FAILED: {e}")
    sys.exit(2)
print("chain OK" if r["ok"] else f"CHAIN BROKEN: {r['problems']}")
sys.exit(0 if r["ok"] else 3)
