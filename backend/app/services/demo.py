"""Demo mode: creates clearly-flagged demo servers and replays synthetic raw log lines through the REAL ingest pipeline.
Only runs on explicit admin request while SENTINELX_DEMO_MODE=true. Demo servers are marked is_demo."""

import random
import threading
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from ..core.security import new_api_key
from ..ml import engine as ml
from ..models import MLPrediction, Server, session_scope
from . import runtime

DEMO = [
    ("demo-web-01", "web01.demo.local", "10.10.0.11", "nginx_access"),
    ("demo-web-02", "web02.demo.local", "10.10.0.12", "nginx_access"),
    ("demo-auth-01", "auth01.demo.local", "10.10.0.21", "linux_auth"),
    ("demo-app-01", "app01.demo.local", "10.10.0.31", "application"),
]


def _access(ts, ip, path, code, size) -> str:
    return f'{ip} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {path} HTTP/1.1" {code} {size} "-" "demo"'


def _auth(ts, ip, ok, user, port) -> str:
    kind = "Accepted password" if ok else "Failed password"
    return f"{ts.strftime('%b %d %H:%M:%S')} auth01 sshd[1022]: {kind} for {user} from {ip} port {port} ssh2"


def seed(seed_val: int = 7, minutes: int = 90) -> dict:
    rng = random.Random(seed_val)
    t0 = datetime.now(UTC) - timedelta(minutes=minutes)
    with session_scope() as s:
        servers = {}
        keys = {}
        for name, host, ip, _ in DEMO:
            srv = s.scalar(select(Server).where(Server.name == name))
            if not srv:
                key, prefix, h = new_api_key()
                srv = Server(name=name, hostname=host, ip=ip, key_prefix=prefix, key_hash=h, is_demo=True)
                s.add(srv)
                s.flush()
                keys[name] = key
            servers[name] = srv.id
    per: dict[str, list] = {n: [] for n, *_ in DEMO}
    users = ["alice", "bob", "carol", "deploy"]
    paths = ["/", "/index.html", "/api/items", "/login", "/static/app.js", "/products", "/health"]
    good_ips = [f"203.0.113.{i}" for i in range(1, 41)]
    for ip in good_ips:  # normal traffic, spaced ~20-40s apart
        t = t0 + timedelta(seconds=rng.randint(0, 60))
        while t < t0 + timedelta(minutes=minutes):
            n = rng.choice(["demo-web-01", "demo-web-02"])
            per[n].append((t, "nginx_access", _access(t, ip, rng.choice(paths), rng.choices([200, 304, 404], [88, 8, 4])[0], rng.randint(200, 9000))))
            if rng.random() < 0.15:
                per["demo-auth-01"].append((t, "linux_auth", _auth(t, ip, True, rng.choice(users), rng.randint(30000, 60000))))
            t += timedelta(seconds=rng.randint(20, 45))
    # attack-like patterns (synthetic)
    a = t0 + timedelta(minutes=minutes - 30)
    for i in range(40):  # brute force
        per["demo-auth-01"].append(
            (
                a + timedelta(seconds=i),
                "linux_auth",
                _auth(a + timedelta(seconds=i), "198.51.100.23", False, rng.choice(["root", "admin", "oracle"]), 40000 + i),
            )
        )
    b = t0 + timedelta(minutes=minutes - 20)
    for i in range(60):  # web scanning
        ts = b + timedelta(seconds=i * 0.5)
        per["demo-web-01"].append((ts, "nginx_access", _access(ts, "198.51.100.77", f"/wp-admin/{i}.php", 404, 150)))
    c = t0 + timedelta(minutes=minutes - 10)
    ts = c
    per["demo-web-02"].append((ts, "nginx_access", _access(ts, "192.0.2.55", "/export/full.zip", 200, 120_000_000)))
    for i in range(14):  # 5xx burst
        ts = t0 + timedelta(minutes=minutes - 5, seconds=i * 2)
        per["demo-web-02"].append((ts, "nginx_access", _access(ts, "203.0.113.9", "/api/items", 502, 90)))
    ts = t0 + timedelta(minutes=minutes - 3)
    per["demo-app-01"].append((ts, "application", f"{ts:%Y-%m-%d %H:%M:%S} CRITICAL worker crashed: segfault at 0x0 password=hunter2"))
    total = 0
    for name, items in per.items():
        items.sort(key=lambda x: x[0])
        for i in range(0, len(items), 500):
            chunk = items[i : i + 500]
            st = chunk[0][1]
            while runtime.ingest_q.qsize() > 50:  # stay within queue limits
                threading.Event().wait(0.05)
            runtime.enqueue(servers[name], st, [{"raw": r, "timestamp": None} for _, _, r in chunk])
            total += len(chunk)
    return {"queued_events": total, "servers": list(servers), "new_keys_shown_once": keys}


def finish_async() -> None:
    """After the queue drains, train the anomaly model from the collected feature windows."""

    def run() -> None:
        runtime.ingest_q.join()
        try:
            with session_scope() as s:
                rows = [p.features for p in s.scalars(select(MLPrediction).order_by(MLPrediction.id.desc()).limit(20000))]
            m, metrics, imp = ml.train(rows)
            ml.activate(m)
            from ..api.routes import save_model_meta

            save_model_meta(m, metrics, imp)
        except ValueError as e:
            runtime.log.warning("demo training skipped: %s", e)

    threading.Thread(target=run, daemon=True).start()


def run_demo() -> None:
    seed()
    finish_async()
