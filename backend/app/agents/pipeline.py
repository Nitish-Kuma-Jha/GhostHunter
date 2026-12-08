"""Durable event pipeline. Request threads only enqueue (never open a second DB transaction); one writer thread persists
AppEvent / DbChangeEvent rows and the Ghost outbox (monotonic per-source sequence); one sender thread ships the outbox to the
independent Ghost Event Informer with HMAC signatures and retries. Unavailable Ghost never blocks the app: events stay pending."""

import hashlib
import hmac
import json
import logging
import queue
import threading
import time
import urllib.request
import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select

from ..core.config import get_settings
from ..models import AppEvent, DbChangeEvent, GhostOutbox, session_scope
from . import context as cx

log = logging.getLogger("sentinelx.pipeline")
SEV = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SOURCES = ("app", "db-agent", "backend-agent", "unified-agent")
Q: queue.Queue = queue.Queue(maxsize=100_000)
stats: dict = {
    "dropped": 0,
    "written": 0,
    "writer_beat": 0.0,
    "sender_beat": 0.0,
    "ghost_ok_at": None,
    "ghost_error": None,
    "last_flush_error": None,
    "sent": 0,
}
beats: dict[str, float] = {}  # agent name -> monotonic-ish epoch of last loop iteration (honest liveness)
_stop = threading.Event()
_threads: list[threading.Thread] = []
_seq: dict[str, int] = {}


def _put(kind: str, d: dict) -> None:
    try:
        Q.put_nowait((kind, d))
    except queue.Full:
        stats["dropped"] += 1


def app_event(
    component: str,
    event_type: str,
    severity: str = "INFO",
    message: str = "",
    resource: str = "",
    detail: dict | None = None,
    ghost: str | None = None,
    verification: str = "unverified",
    actor: str | None = None,
) -> str:
    from ..core.security import redact

    eid = uuid.uuid4().hex
    d = {
        "event_id": eid,
        "ts": datetime.now(UTC),
        "component": component,
        "event_type": event_type[:48],
        "severity": severity if severity in SEV else "INFO",
        "request_id": cx.request_id.get(),
        "trace_id": cx.trace_id.get(),
        "actor": actor or cx.actor.get(),
        "resource": resource[:255],
        "message": redact(message)[:1000],
        "detail": detail or {},
    }
    _put("app", d)
    if ghost:
        _put(
            "ghost",
            {
                "source": ghost,
                "event_id": eid,
                "ts": d["ts"].isoformat(),
                "etype": event_type,
                "severity": d["severity"],
                "component": component,
                "correlation_id": d["request_id"] or "",
                "resource": resource,
                "verification": verification,
                "evidence_ref": f"sentinelx:app_events:{eid}",
                "payload": {**(detail or {}), "message": d["message"], "actor": d["actor"]},
            },
        )
    return eid


def finding(agent: str, etype: str, severity: str, payload: dict, resource: str = "", verified: bool = False, message: str = "") -> str:
    """A security/operational finding raised by an agent: stored locally AND forwarded to the independent Ghost service."""
    return app_event(
        "agent",
        etype,
        severity,
        message or etype.replace("_", " "),
        resource,
        {**payload, "agent": agent},
        ghost=agent,
        verification="verified" if verified else "unverified",
    )


def db_change(table: str, op: str, pk: str, detail: dict, source: str = "cdc", verification: str = "committed") -> None:
    eid = uuid.uuid4().hex
    d = {
        "event_id": eid,
        "ts": datetime.now(UTC),
        "table_name": table,
        "op": op,
        "pk": str(pk)[:64],
        "request_id": cx.request_id.get(),
        "trace_id": cx.trace_id.get(),
        "actor": cx.actor.get(),
        "job_exec_id": cx.job_exec_id.get(),
        "source": source,
        "verification": verification,
        "detail": detail,
    }
    _put("db", d)
    _put(
        "ghost",
        {
            "source": "db-agent",
            "event_id": eid,
            "ts": d["ts"].isoformat(),
            "etype": f"db_{op}",
            "severity": "INFO",
            "component": "database",
            "correlation_id": d["request_id"] or "",
            "resource": f"{table}:{d['pk']}",
            "verification": "verified" if verification == "committed" else "unverified",
            "evidence_ref": f"sentinelx:db_change_events:{eid}",
            "payload": {
                "table": table,
                "op": op,
                "actor": d["actor"],
                "job_exec_id": d["job_exec_id"],
                **{k: v for k, v in detail.items() if k in ("changed", "role", "active")},
            },
        },
    )


def flush(timeout: float = 15.0) -> bool:
    """Wait until queued events are persisted (used by tests, shutdown, and synchronous admin actions)."""
    end = time.time() + timeout
    while Q.unfinished_tasks and time.time() < end:
        time.sleep(0.02)
    return not Q.unfinished_tasks


def _next_seq(s, source: str) -> int:
    if source not in _seq:
        _seq[source] = s.scalar(select(func.max(GhostOutbox.seq)).where(GhostOutbox.source == source)) or 0
    _seq[source] += 1
    return _seq[source]


def _writer() -> None:
    from ..services import runtime

    while not _stop.is_set():
        stats["writer_beat"] = time.time()
        try:
            batch = [Q.get(timeout=1.0)]
        except queue.Empty:
            continue
        while len(batch) < 200:
            try:
                batch.append(Q.get_nowait())
            except queue.Empty:
                break
        pub = []
        try:
            with session_scope() as s:
                for kind, d in batch:
                    if kind == "app":
                        s.add(AppEvent(**d))
                        if d["severity"] != "INFO" or d["component"] in ("agent", "control"):
                            pub.append(d)
                    elif kind == "db":
                        s.add(DbChangeEvent(**d))
                    elif kind == "ghost":
                        src = d.pop("source")
                        seq = _next_seq(s, src)
                        s.add(GhostOutbox(source=src, seq=seq, event_id=d["event_id"], payload={**d, "src_seq": seq}))
            stats["written"] += len(batch)
            for d in pub:
                runtime.hub.publish(
                    "appevent",
                    {
                        "id": d["event_id"],
                        "ts": d["ts"],
                        "component": d["component"],
                        "event_type": d["event_type"],
                        "severity": d["severity"],
                        "message": d["message"],
                    },
                )
        except Exception as ex:  # noqa: BLE001 - must never kill the writer
            _seq.clear()
            stats["last_flush_error"] = str(ex)[:200]
            log.error("pipeline flush failed: %s", ex)
        finally:
            for _ in batch:
                Q.task_done()


def _url(base: str, path: str) -> str:
    if not base.startswith(("http://", "https://")):
        raise ValueError("SENTINELX_GHOST_URL must be http(s)")
    return base.rstrip("/") + path


def _post(path: str, source: str, obj: dict) -> dict:
    s = get_settings()
    body = json.dumps(obj, default=str).encode()
    ts = str(time.time())
    secret = json.loads(s.ghost_secrets)[source]
    sig = hmac.new(secret.encode(), f"{ts}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest()
    req = urllib.request.Request(  # noqa: S310  # nosec B310 - scheme validated by _url()
        _url(s.ghost_url, path),
        data=body,
        headers={"Content-Type": "application/json", "X-Ghost-Source": source, "X-Ghost-Timestamp": ts, "X-Ghost-Signature": sig},
    )  # noqa: S310  # nosec B310
    with urllib.request.urlopen(req, timeout=8) as r:  # noqa: S310 - URL is admin configuration  # nosec B310
        return json.loads(r.read() or b"{}")


def configured() -> bool:
    s = get_settings()
    try:
        return bool(s.ghost_url and s.ghost_secrets and all(k in json.loads(s.ghost_secrets) for k in SOURCES))
    except ValueError:
        return False


def send_pending() -> int:
    """One sender pass: ship pending outbox rows per source. Returns rows sent."""
    if not configured():
        return 0
    n = 0
    for src in SOURCES:
        with session_scope() as s:
            rows = s.scalars(select(GhostOutbox).where(GhostOutbox.source == src, GhostOutbox.state == "pending").order_by(GhostOutbox.seq).limit(200)).all()
            if not rows:
                continue
            try:
                res = _post("/v1/ingest", src, {"events": [r.payload for r in rows]})
                for r in rows:
                    r.state, r.sent_at = "sent", datetime.now(UTC)
                n += len(rows)
                stats.update(ghost_ok_at=time.time(), ghost_error=None, sent=stats["sent"] + len(rows))
                if res.get("rejected"):
                    log.error("ghost rejected %s events", res["rejected"])
            except Exception as ex:  # noqa: BLE001 - Ghost down must not affect the app
                for r in rows:
                    r.attempts += 1
                    r.last_error = str(ex)[:200]
                stats["ghost_error"] = str(ex)[:200]
    return n


def _sender() -> None:
    last_hb = 0.0
    while not _stop.wait(1.0):
        stats["sender_beat"] = time.time()
        try:
            if not configured():
                continue
            send_pending()
            if time.time() - last_hb > 30:
                last_hb = time.time()
                for src in SOURCES:  # heartbeat only for identities whose loop is actually alive
                    if src == "app" or time.time() - beats.get(src, 0) < 90:
                        try:
                            _post("/v1/heartbeat", src, {})
                        except Exception as ex:  # noqa: BLE001
                            stats["ghost_error"] = str(ex)[:200]
        except Exception as ex:  # noqa: BLE001
            stats["ghost_error"] = str(ex)[:200]


def ghost_status() -> dict:
    """Live status from the independent service (read-only token). Never reports 'healthy' when it cannot be verified."""
    s = get_settings()
    if not configured() or not s.ghost_status_token:
        return {"available": False, "state": "unavailable", "reason": "Ghost Event Informer is not configured"}
    try:
        req = urllib.request.Request(_url(s.ghost_url, "/v1/status"), headers={"Authorization": "Bearer " + s.ghost_status_token})  # noqa: S310  # nosec B310
        with urllib.request.urlopen(req, timeout=4) as r:  # noqa: S310  # nosec B310
            st = json.loads(r.read())
    except Exception as ex:  # noqa: BLE001
        return {"available": False, "state": "unavailable", "reason": f"Ghost unreachable: {str(ex)[:100]}"}
    bad = [x["name"] for x in st["sources"] if x["state"] != "healthy"]
    reasons = (
        ([f"sources not healthy: {', '.join(bad)}"] if bad else [])
        + (["last chain verification FAILED"] if st.get("last_verify") and not st["last_verify"]["ok"] else [])
        + (["alert deliveries failed"] if st["deliveries_failed"] else [])
    )
    return {"available": True, "state": "degraded" if reasons else "healthy", "reason": "; ".join(reasons), **st}


def start() -> None:
    _stop.clear()
    _seq.clear()
    while not Q.empty():
        try:
            Q.get_nowait()
            Q.task_done()
        except queue.Empty:
            break
    stats.update(dropped=0, written=0, last_flush_error=None, ghost_error=None, sent=0, writer_beat=time.time(), sender_beat=time.time())
    _threads[:] = [threading.Thread(target=_writer, name="pipeline-writer", daemon=True), threading.Thread(target=_sender, name="ghost-sender", daemon=True)]
    for t in _threads:
        t.start()


def stop() -> None:
    flush(5)
    _stop.set()
    for t in _threads:
        t.join(timeout=3)
    _threads.clear()


def writer_alive() -> bool:
    return any(t.name == "pipeline-writer" and t.is_alive() for t in _threads) and time.time() - stats["writer_beat"] < 10
