#!/usr/bin/env python3
"""Generate SYNTHETIC sample logs (clearly fake) for demos: normal traffic + injected attack scenarios.
Output: data/sample_logs/{auth.log,nginx_access.log,app.log,windows_events.jsonl,custom.csv}. Timestamps end 'now' so they appear in 24h views."""

import argparse
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--minutes", type=int, default=60)
ap.add_argument("--out", default=str(Path(__file__).resolve().parents[1] / "data" / "sample_logs"))
ap.add_argument("--seed", type=int, default=11)
a = ap.parse_args()
rng = random.Random(a.seed)
out = Path(a.out)
out.mkdir(parents=True, exist_ok=True)
end = datetime.now(UTC)
t0 = end - timedelta(minutes=a.minutes)
at = lambda m, s=0: t0 + timedelta(minutes=m, seconds=s)  # noqa: E731
good = [f"203.0.113.{i}" for i in range(1, 31)]
paths = ["/", "/index.html", "/api/items", "/products", "/login", "/static/app.js", "/health"]
nginx, auth, app, win, csvr = [], [], [], [], ["timestamp,level,service,message"]


def ng(t, ip, p, code, size):
    nginx.append((t, f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S +0000}] "GET {p} HTTP/1.1" {code} {size} "-" "Mozilla/5.0"'))


def au(t, ip, ok, user):
    auth.append(
        (
            t,
            f"{t:%b %d %H:%M:%S} auth01 sshd[1022]: {'Accepted password' if ok else 'Failed password'} for {user} from {ip} port {rng.randint(30000, 60000)} ssh2",
        )
    )


for ip in good:  # normal behaviour
    m = rng.random() * 2
    while m < a.minutes:
        t = at(m)
        ng(t, ip, rng.choice(paths), rng.choices([200, 304, 404], [88, 8, 4])[0], rng.randint(200, 9000))
        if rng.random() < 0.1:
            au(t, ip, True, rng.choice(["alice", "bob", "deploy"]))
        if rng.random() < 0.05:
            app.append((t, f"{t:%Y-%m-%d %H:%M:%S} INFO request handled in {rng.randint(10, 300)}ms"))
        m += rng.uniform(0.3, 0.8)
S = a.minutes
for i in range(30):  # 1 SSH brute force
    t = at(S - 40, i)
    au(t, "198.51.100.23", False, rng.choice(["root", "admin", "oracle", "test"]))
for i in range(60):  # 2 web scanner
    ng(at(S - 30, i * 0.5), "198.51.100.77", f"/wp-admin/{rng.choice(['x', 'setup', 'cfg'])}{i}.php", 404, 150)
ng(at(S - 25), "192.0.2.55", "/export/customers_full.zip", 200, 120_000_000)  # 3 large download
for i in range(14):  # 4 5xx outage burst
    ng(at(S - 15, i * 2), "203.0.113.9", "/api/items", 502, 90)
    app.append((at(S - 15, i * 2), f"{at(S - 15, i * 2):%Y-%m-%d %H:%M:%S} ERROR upstream timeout connecting to db-01 (attempt {i})"))
app.append(
    (at(S - 10), f"{at(S - 10):%Y-%m-%d %H:%M:%S} CRITICAL worker crashed: segfault at 0x0 password=hunter2 api_key=abc123")
)  # 5 crash + secrets (redacted)
for i in range(8):  # 6 Windows failed logons + log cleared
    win.append(
        (at(S - 8, i), json.dumps({"timestamp": at(S - 8, i).isoformat(), "EventID": 4625, "TargetUserName": "Administrator", "IpAddress": "192.0.2.99"}))
    )
win.append((at(S - 7), json.dumps({"timestamp": at(S - 7).isoformat(), "EventID": 1102, "message": "The audit log was cleared"})))
win.append((at(S - 20), json.dumps({"timestamp": at(S - 20).isoformat(), "EventID": 4624, "TargetUserName": "bob", "IpAddress": "203.0.113.5"})))
for m, lv, sv, msg in [
    (5, "INFO", "billing", "invoice batch started"),
    (20, "WARNING", "billing", "retry payment gateway"),
    (35, "ERROR", "billing", "payment gateway timeout"),
    (50, "INFO", "billing", "batch finished"),
]:
    csvr.append(f"{at(m).isoformat()},{lv},{sv},{msg}")
for name, rows in (("nginx_access.log", nginx), ("auth.log", auth), ("app.log", app), ("windows_events.jsonl", win)):
    (out / name).write_text("\n".join(r for _, r in sorted(rows)) + "\n")
(out / "custom.csv").write_text("\n".join(csvr) + "\n")
print(f"Wrote {len(nginx)} nginx, {len(auth)} auth, {len(app)} app, {len(win)} windows, {len(csvr) - 1} csv lines to {out}")
