"""Runtime services: live hub (WebSocket fan-out), bounded ingest queue + worker, alerting, error intelligence, watchdog."""

import asyncio
import hashlib
import json
import logging
import queue
import threading
import time
import traceback
from collections import deque
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select

from ..agents import pipeline
from ..core.config import get_settings
from ..core.security import redact
from ..models import Alert, AppError, CollectorHealth, LogEvent, MLPrediction, SecurityEvent, Server, session_scope
from . import parsers
from .detector import Detector

log = logging.getLogger("sentinelx.runtime")
detector = Detector()


class Hub:
    """In-process pub/sub. Slow consumers lose oldest messages (backpressure protection).
    Single-process only: scaling to multiple API workers needs Redis pub/sub (documented limitation)."""

    def __init__(self) -> None:
        self.subs: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = set()
        self.lock = threading.Lock()

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        with self.lock:
            self.subs.add((asyncio.get_running_loop(), q))
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self.lock:
            self.subs = {s for s in self.subs if s[1] is not q}

    def publish(self, kind: str, data: dict) -> None:
        msg = json.dumps({"type": kind, "data": data}, default=str)
        with self.lock:
            subs = list(self.subs)
        for loop, q in subs:

            def put(q=q) -> None:
                if q.full():
                    q.get_nowait()
                q.put_nowait(msg)

            try:
                loop.call_soon_threadsafe(put)
            except RuntimeError:  # loop closed
                self.unsubscribe(q)


hub = Hub()


class Stats:
    def __init__(self) -> None:
        self.start = time.time()
        self.processed = 0
        self.failed = 0
        self.rejected = 0
        self.worker_beat = 0.0
        self.recent: deque = deque(maxlen=600)  # (epoch, n)
        self.api_ms: deque = deque(maxlen=500)
        self.ws_clients = 0
        self.lock = threading.Lock()

    def eps(self, span: float = 10.0) -> float:
        t = time.time()
        return round(sum(n for ts, n in list(self.recent) if t - ts <= span) / span, 2)


stats = Stats()
ingest_q: queue.Queue = queue.Queue()
_stop = threading.Event()
_threads: list[threading.Thread] = []


# ---------------- error intelligence ----------------
def capture_error(kind: str, message: str, where: str = "", stack: str = "", severity: str = "error") -> None:
    """Group by fingerprint (type + location + normalised message); store redacted stack; never raises."""
    try:
        msg = redact(message)[:2000]
        fp = hashlib.sha1(f"{kind}|{where}|{''.join(c for c in msg[:80] if not c.isdigit())}".encode(), usedforsecurity=False).hexdigest()
        with session_scope() as s:
            e = s.scalar(select(AppError).where(AppError.fingerprint == fp))
            if e:
                e.count += 1
                e.last_seen = datetime.now(UTC)
                if e.status == "resolved":
                    e.status = "new"  # regression
            else:
                e = AppError(fingerprint=fp, kind=kind[:64], message=msg, where=where[:255], stack=redact(stack)[:8000], severity=severity)
                s.add(e)
            s.flush()
            hub.publish("app_error", {"id": e.id, "kind": e.kind, "count": e.count, "severity": e.severity})
            pipeline.app_event(
                "backend", "exception", "HIGH" if severity == "critical" else "MEDIUM", f"{kind}: {msg[:200]}", where, {"fingerprint": fp, "count": e.count}
            )
            if e.count in (1, 10, 100):
                upsert_alert(s, "system", f"App error: {e.kind}", "high" if e.count > 1 else "medium", f"apperr:{fp}", None, None)
    except Exception:  # noqa: BLE001
        log.exception("capture_error failed")


# ---------------- alerts ----------------
def upsert_alert(s, kind: str, title: str, sev: str, key: str, server_id: str | None, event_id: str | None) -> Alert:
    a = s.scalar(select(Alert).where(Alert.dedup_key == key, Alert.status != "resolved"))
    if a:
        a.count += 1
        a.last_seen = datetime.now(UTC)
        if ["low", "medium", "high", "critical"].index(sev) > ["low", "medium", "high", "critical"].index(a.severity):
            a.severity = sev
    else:
        a = Alert(kind=kind, title=title[:255], severity=sev, dedup_key=key[:255], server_id=server_id, event_id=event_id)
        s.add(a)
    s.flush()
    hub.publish("alert", {"id": a.id, "title": a.title, "severity": a.severity, "count": a.count, "status": a.status, "kind": a.kind})
    return a


def _sev_title(cat: str) -> str:
    return cat.replace("_", " ").title()


# ---------------- ingest worker ----------------
def enqueue(server_id: str, source_type: str, entries: list[dict], header: list[str] | None = None) -> bool:
    if ingest_q.qsize() >= get_settings().ingest_queue_max:
        stats.rejected += len(entries)
        return False
    ingest_q.put((server_id, source_type, entries, header))
    return True


def process_batch(server_id: str, source_type: str, entries: list[dict], header: list[str] | None) -> int:
    n = 0
    with session_scope() as s:
        srv = s.get(Server, server_id)
        if not srv:
            return 0
        if srv.status != "online":
            if srv.status == "offline":
                upsert_alert(s, "server", f"Collector recovered: {srv.name}", "low", f"recovered:{srv.id}", srv.id, None)
            srv.status = "online"
            hub.publish("server", {"id": srv.id, "status": "online"})
        srv.last_seen = datetime.now(UTC)
        for old in s.scalars(select(Alert).where(Alert.dedup_key == f"offline:{srv.id}", Alert.status != "resolved")):
            old.status = "resolved"
        for e in entries:
            try:
                p = parsers.parse(source_type, e.get("raw"), e.get("timestamp"), e.get("fields"), header)
                row = LogEvent(
                    server_id=server_id,
                    ts=p["ts"],
                    source=source_type,
                    severity=p["severity"],
                    message=p["message"],
                    src_ip=p["src_ip"],
                    user=p["user"],
                    status_code=p["status_code"],
                    fields=p["fields"],
                )
                s.add(row)
                s.flush()
                hub.publish(
                    "log",
                    {
                        "id": row.id,
                        "ts": row.ts,
                        "server": srv.name,
                        "server_id": srv.id,
                        "source": row.source,
                        "severity": row.severity,
                        "message": row.message,
                        "src_ip": row.src_ip,
                    },
                )
                findings, preds = detector.process(server_id, p)
                for pr in preds:
                    s.add(MLPrediction(**pr))
                for f in findings:
                    ev_id = None
                    if f["security"]:
                        ev = SecurityEvent(
                            ts=p["ts"],
                            server_id=server_id,
                            src_ip=f["src_ip"],
                            dst=srv.name,
                            category=f["category"],
                            severity=f["severity"],
                            risk=f["risk"],
                            confidence=f["confidence"],
                            method=f["method"],
                            explanation=f["explanation"],
                            steps=f["steps"],
                            evidence=f["evidence"],
                        )
                        s.add(ev)
                        s.flush()
                        ev_id = ev.id
                        hub.publish(
                            "event",
                            {
                                "id": ev.id,
                                "ts": ev.ts,
                                "src_ip": ev.src_ip,
                                "server_id": server_id,
                                "server": srv.name,
                                "category": ev.category,
                                "severity": ev.severity,
                                "risk": ev.risk,
                                "method": ev.method,
                                "explanation": ev.explanation,
                            },
                        )
                    upsert_alert(
                        s,
                        "threat" if f["security"] else "server",
                        f"{_sev_title(f['category'])} - {f['src_ip'] or srv.name}",
                        f["severity"],
                        f"{f['category']}:{server_id}:{f['src_ip']}",
                        server_id,
                        ev_id,
                    )
                n += 1
            except Exception as ex:  # noqa: BLE001  one bad line must not kill the batch
                stats.failed += 1
                capture_error("IngestError", str(ex), "process_batch", traceback.format_exc())
    stats.processed += n
    stats.recent.append((time.time(), n))
    return n


def _worker() -> None:
    while not _stop.is_set():
        stats.worker_beat = time.time()
        try:
            item = ingest_q.get(timeout=1.0)
        except queue.Empty:
            continue
        try:
            process_batch(*item)
        except Exception as ex:  # noqa: BLE001
            stats.failed += 1
            capture_error("WorkerError", str(ex), "ingest_worker", traceback.format_exc(), "critical")
        finally:
            ingest_q.task_done()


def _watchdog() -> None:
    """Marks silent collectors offline, applies retention. Interval 15s / retention hourly."""
    last_ret = 0.0
    while not _stop.wait(15):
        try:
            cut = datetime.now(UTC) - timedelta(seconds=get_settings().offline_after_seconds)
            with session_scope() as s:
                for srv in s.scalars(select(Server).where(Server.status == "online", Server.last_seen < cut)):
                    srv.status = "offline"
                    upsert_alert(s, "server", f"Collector offline: {srv.name}", "high", f"offline:{srv.id}", srv.id, None)
                    hub.publish("server", {"id": srv.id, "status": "offline"})
            if time.time() - last_ret > 3600:
                last_ret = time.time()
                from ..agents import backend_agent

                with backend_agent.job_run("retention") as run:
                    run["result"] = apply_retention()
        except Exception as ex:  # noqa: BLE001
            capture_error("WatchdogError", str(ex), "watchdog", traceback.format_exc())


def apply_retention() -> dict:
    cut = datetime.now(UTC) - timedelta(days=get_settings().retention_days)
    with session_scope() as s:
        r = {t.__tablename__: getattr(s.execute(delete(t).where(t.ts < cut)), "rowcount", 0) for t in (LogEvent, MLPrediction, CollectorHealth)}
    return r


def start_workers() -> None:
    _stop.clear()
    stats.worker_beat = time.time()
    _threads[:] = [threading.Thread(target=_worker, name="ingest-worker", daemon=True), threading.Thread(target=_watchdog, name="watchdog", daemon=True)]
    for t in _threads:
        t.start()


def stop_workers() -> None:
    _stop.set()
    for t in _threads:
        t.join(timeout=3)
    _threads.clear()


def worker_alive() -> bool:
    return any(t.name == "ingest-worker" and t.is_alive() for t in _threads) and time.time() - stats.worker_beat < 10
