"""REST + WebSocket API (prefix /api/v1)."""

import asyncio
import csv
import io
import json
import logging
import threading
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

import psutil
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func, or_, select, text, update
from sqlalchemy.orm import Session

from ..agents import pipeline
from ..core.config import get_settings
from ..core.security import create_token, csv_safe, decrypt_text, encrypt_text, hash_password, new_api_key, verify_password
from ..ml import engine as ml
from ..ml import legacy_engine
from ..models import (
    Alert,
    AppError,
    AuditLog,
    CollectorHealth,
    Incident,
    IncidentNote,
    LogEvent,
    MLPrediction,
    ModelMeta,
    SecurityEvent,
    Server,
    User,
    get_db,
    session_scope,
)
from ..services import demo, runtime
from . import deps
from .deps import (
    EventPatch,
    Heartbeat,
    IncidentIn,
    IncidentPatch,
    LogBatch,
    NoteIn,
    PageParams,
    ServerIn,
    TextIn,
    UserIn,
    audit,
    current_user,
    limiter,
    paginate,
    require,
    row,
    server_from_key,
)

r = APIRouter(prefix="/api/v1")
log = logging.getLogger("sentinelx.api")
SEV_ORDER = ["low", "medium", "high", "critical"]


# ------------------------------------------------------------------ auth
_fails: dict[str, list[float]] = {}


@r.post("/auth/login")
def login(req: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    ip = deps.client_ip(req)
    if not limiter.allow("login:" + ip, 10):
        raise HTTPException(429, "Too many login attempts")
    now = time.time()
    recent = [t for t in _fails.get(form.username, []) if now - t < 900]
    if len(recent) >= 5:
        raise HTTPException(429, "Account temporarily locked; retry in 15 minutes")
    u = db.scalar(select(User).where(User.username == form.username))
    ok = bool(u and u.active and verify_password(form.password, u.password_hash))
    if not ok:
        _fails[form.username] = recent + [now]
        audit(db, form.username[:64], "login_failed", req=req)
        db.commit()
        pipeline.app_event("auth", "auth_failure", "LOW", f"failed login for {form.username[:40]}", ip, ghost="app", actor=form.username[:64])
        raise HTTPException(401, "Invalid username or password")
    _fails.pop(form.username, None)
    assert u is not None  # noqa: S101  (ok is False when u is None)
    audit(db, u.username, "login", req=req)
    pipeline.app_event("auth", "auth_success", "INFO", "login", ip, actor=u.username)
    return {"access_token": create_token(u.username, u.role), "token_type": "bearer", "role": u.role, "username": u.username}


@r.get("/auth/me")
def me(u: User = Depends(current_user)):
    return {"username": u.username, "role": u.role}


@r.get("/users")
def users(_: User = Depends(current_user), db: Session = Depends(get_db)):
    return [{"username": x.username, "role": x.role} for x in db.scalars(select(User).where(User.active))]


@r.post("/users", status_code=201)
def create_user(body: UserIn, req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    if db.scalar(select(User).where(User.username == body.username)):
        raise HTTPException(409, "User exists")
    db.add(User(username=body.username, password_hash=hash_password(body.password), role=body.role))
    audit(db, a.username, "user_create", body.username, req, role=body.role)
    return {"username": body.username, "role": body.role}


# ------------------------------------------------------------------ servers & collectors
def _srv(s: Server, db: Session) -> dict:
    h = db.scalar(select(CollectorHealth).where(CollectorHealth.server_id == s.id).order_by(CollectorHealth.ts.desc()))
    since = datetime.now(UTC) - timedelta(hours=24)
    d = row(s, "key_hash")
    d["events_24h"] = db.scalar(select(func.count()).select_from(LogEvent).where(LogEvent.server_id == s.id, LogEvent.ts >= since))
    d["open_alerts"] = db.scalar(select(func.count()).select_from(Alert).where(Alert.server_id == s.id, Alert.status != "resolved"))
    d["metrics"] = row(h, "id", "server_id") if h else None
    return d


@r.post("/servers", status_code=201)
def add_server(body: ServerIn, req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    if db.scalar(select(Server).where(Server.name == body.name)):
        raise HTTPException(409, "Server name exists")
    key, prefix, h = new_api_key()
    s = Server(**body.model_dump(), key_prefix=prefix, key_hash=h)
    db.add(s)
    audit(db, a.username, "server_create", body.name, req)
    db.flush()
    return {**row(s, "key_hash"), "api_key": key, "api_key_notice": "Shown once. Store it in the collector's environment."}


@r.post("/servers/{sid}/rotate-key")
def rotate(sid: str, req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    s = db.get(Server, sid) or _404()
    key, s.key_prefix, s.key_hash = new_api_key()
    audit(db, a.username, "server_key_rotate", s.name, req)
    return {"api_key": key, "api_key_notice": "Shown once. The previous key is now invalid."}


def _404():
    raise HTTPException(404, "Not found")


@r.get("/servers")
def servers(_: User = Depends(current_user), db: Session = Depends(get_db)):
    return [_srv(s, db) for s in db.scalars(select(Server).order_by(Server.name))]


@r.get("/servers/{sid}/health")
def server_health(sid: str, _: User = Depends(current_user), db: Session = Depends(get_db)):
    s = db.get(Server, sid) or _404()
    hist = db.scalars(select(CollectorHealth).where(CollectorHealth.server_id == sid).order_by(CollectorHealth.ts.desc()).limit(60)).all()
    last_log = db.scalar(select(func.max(LogEvent.ts)).where(LogEvent.server_id == sid))
    sev = dict(db.execute(select(LogEvent.severity, func.count()).where(LogEvent.server_id == sid).group_by(LogEvent.severity)).all())
    return {**_srv(s, db), "last_log_at": last_log, "log_counts": sev, "history": [row(h, "id", "server_id") for h in reversed(hist)]}


@r.post("/collector/heartbeat")
def heartbeat(body: Heartbeat, srv: Server = Depends(server_from_key), db: Session = Depends(get_db)):
    db.add(CollectorHealth(server_id=srv.id, **body.model_dump()))
    s = db.get(Server, srv.id) or _404()
    s.last_seen = datetime.now(UTC)
    if s.status != "online":
        s.status = "online"
        runtime.hub.publish("server", {"id": s.id, "status": "online"})
    return {"ok": True}


# ------------------------------------------------------------------ logs
@r.post("/logs/ingest", status_code=202)
def ingest(batch: LogBatch, srv: Server = Depends(server_from_key)):
    if len(batch.entries) > get_settings().ingest_batch_max:
        raise HTTPException(413, f"Max {get_settings().ingest_batch_max} entries per batch")
    entries = [e.model_dump() for e in batch.entries if e.raw or e.fields]
    if not runtime.enqueue(srv.id, batch.source_type, entries, batch.header):
        raise HTTPException(503, "Ingest queue full; retry later", headers={"Retry-After": "5"})
    return {"accepted": len(entries), "queue_depth": runtime.ingest_q.qsize()}


def _log_q(server_id, severity, source, q, src_ip, since, until, status_min):
    qq = select(LogEvent)
    if server_id:
        qq = qq.where(LogEvent.server_id == server_id)
    if severity:
        qq = qq.where(LogEvent.severity.in_(severity.split(",")))
    if source:
        qq = qq.where(LogEvent.source == source)
    if src_ip:
        qq = qq.where(LogEvent.src_ip == src_ip)
    if since:
        qq = qq.where(LogEvent.ts >= since)
    if until:
        qq = qq.where(LogEvent.ts <= until)
    if status_min:
        qq = qq.where(LogEvent.status_code >= status_min)
    if q:  # parameterised LIKE; wildcards escaped
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        qq = qq.where(or_(LogEvent.message.like(like, escape="\\"), LogEvent.user.like(like, escape="\\")))
    return qq.order_by(LogEvent.ts.desc(), LogEvent.id.desc())


@r.get("/logs")
def logs(
    p: PageParams = Depends(),
    server_id: str | None = None,
    severity: str | None = None,
    source: str | None = None,
    q: str | None = Query(None, max_length=200),
    src_ip: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    status_min: int | None = Query(None, ge=100, le=599),
    _: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    return paginate(db, _log_q(server_id, severity, source, q, src_ip, since, until, status_min), p, lambda x: row(x))


@r.get("/logs/live")
def logs_live(after_id: int = 0, limit: int = Query(100, le=500), _: User = Depends(current_user), db: Session = Depends(get_db)):
    """Polling fallback to the WebSocket: returns logs newer than after_id."""
    rows = db.scalars(select(LogEvent).where(LogEvent.id > after_id).order_by(LogEvent.id).limit(limit)).all()
    return {"items": [row(x) for x in rows], "last_id": rows[-1].id if rows else after_id}


@r.get("/logs/export")
def export_logs(
    req: Request,
    encrypted: bool = False,
    limit: int = Query(50000, le=200000),
    server_id: str | None = None,
    severity: str | None = None,
    q: str | None = None,
    a: User = Depends(require("analyst")),
    db: Session = Depends(get_db),
):
    cols = ["id", "ts", "server_id", "source", "severity", "src_ip", "user", "status_code", "message"]
    audit(db, a.username, "logs_export", "encrypted" if encrypted else "plain", req, limit=limit)
    db.commit()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for x in db.scalars(_log_q(server_id, severity, None, q, None, None, None, None).limit(limit).execution_options(yield_per=1000)):
        w.writerow([csv_safe(getattr(x, c)) if c in ("message", "user", "src_ip") else getattr(x, c) for c in cols])
    data = buf.getvalue()
    if encrypted:
        return Response(encrypt_text(data), media_type="application/octet-stream", headers={"Content-Disposition": "attachment; filename=logs.csv.fernet"})
    return Response(data, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=logs.csv"})


# ------------------------------------------------------------------ security events / alerts
@r.get("/events")
def events(
    p: PageParams = Depends(),
    severity: str | None = None,
    category: str | None = None,
    status: str | None = None,
    server_id: str | None = None,
    _: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    q = select(SecurityEvent)
    for col, v in (
        (SecurityEvent.severity, severity),
        (SecurityEvent.category, category),
        (SecurityEvent.status, status),
        (SecurityEvent.server_id, server_id),
    ):
        if v:
            q = q.where(col == v)
    return paginate(db, q.order_by(SecurityEvent.ts.desc()), p, lambda x: row(x))


@r.get("/events/{eid}")
def event(eid: str, _: User = Depends(current_user), db: Session = Depends(get_db)):
    return row(db.get(SecurityEvent, eid) or _404())


@r.patch("/events/{eid}")
def patch_event(eid: str, body: EventPatch, req: Request, a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    e = db.get(SecurityEvent, eid) or _404()
    e.status = body.status
    audit(db, a.username, "event_status", eid, req, status=body.status)
    return row(e)


@r.get("/alerts")
def alerts(
    p: PageParams = Depends(),
    status: str | None = None,
    severity: str | None = None,
    kind: str | None = None,
    _: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    q = select(Alert)
    for col, v in ((Alert.status, status), (Alert.severity, severity), (Alert.kind, kind)):
        if v:
            q = q.where(col == v)
    return paginate(db, q.order_by(Alert.last_seen.desc()), p, lambda x: row(x))


def _alert_action(aid, status, req, a, db):
    al = db.get(Alert, aid) or _404()
    al.status, al.acknowledged_by = status, a.username
    audit(db, a.username, f"alert_{status}", aid, req)
    runtime.hub.publish("alert", {"id": al.id, "title": al.title, "severity": al.severity, "count": al.count, "status": al.status, "kind": al.kind})
    return row(al)


@r.post("/alerts/{aid}/acknowledge")
def ack_alert(aid: str, req: Request, a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    return _alert_action(aid, "acknowledged", req, a, db)


@r.post("/alerts/{aid}/resolve")
def resolve_alert(aid: str, req: Request, a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    return _alert_action(aid, "resolved", req, a, db)


# ------------------------------------------------------------------ incidents
def _inc(i: Incident, notes=False, db: Session | None = None) -> dict:
    d = row(i)
    if notes:
        d["notes"] = [row(n) for n in i.notes]
        d["events"] = [row(e) for e in db.scalars(select(SecurityEvent).where(SecurityEvent.incident_id == i.id))] if db else []
    return d


@r.get("/incidents")
def incidents(p: PageParams = Depends(), status: str | None = None, _: User = Depends(current_user), db: Session = Depends(get_db)):
    q = select(Incident)
    if status:
        q = q.where(Incident.status == status)
    return paginate(db, q.order_by(Incident.created_at.desc()), p, _inc)


@r.post("/incidents", status_code=201)
def create_incident(body: IncidentIn, req: Request, a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    i = Incident(title=body.title, severity=body.severity, assignee=body.assignee, created_by=a.username)
    db.add(i)
    db.flush()
    if body.event_ids:
        db.execute(update(SecurityEvent).where(SecurityEvent.id.in_(body.event_ids)).values(incident_id=i.id, status="investigating"))
    audit(db, a.username, "incident_create", i.id, req)
    return _inc(i)


@r.get("/incidents/{iid}")
def incident(iid: str, _: User = Depends(current_user), db: Session = Depends(get_db)):
    return _inc(db.get(Incident, iid) or _404(), True, db)


@r.patch("/incidents/{iid}")
def patch_incident(iid: str, body: IncidentPatch, req: Request, a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    i = db.get(Incident, iid) or _404()
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(i, k, v)
    audit(db, a.username, "incident_update", iid, req, **body.model_dump(exclude_unset=True))
    return _inc(i)


@r.post("/incidents/{iid}/notes", status_code=201)
def add_note(iid: str, body: NoteIn, a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    i = db.get(Incident, iid) or _404()
    n = IncidentNote(incident_id=i.id, author=a.username, text=body.text)
    db.add(n)
    db.flush()
    i.updated_at = datetime.now(UTC)
    return row(n)


# ------------------------------------------------------------------ analytics
@r.get("/overview")
def overview(_: User = Depends(current_user), db: Session = Depends(get_db)):
    c = lambda q: db.scalar(q) or 0  # noqa: E731
    return {
        "total_events": c(select(func.count()).select_from(LogEvent)),
        "eps": runtime.stats.eps(),
        "critical_alerts": c(select(func.count()).select_from(Alert).where(Alert.severity == "critical", Alert.status != "resolved")),
        "high_risk_events": c(
            select(func.count()).select_from(SecurityEvent).where(SecurityEvent.risk >= 65, SecurityEvent.status.in_(["open", "investigating"]))
        ),
        "active_threats": c(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.status.in_(["open", "investigating"]))),
        "servers_online": c(select(func.count()).select_from(Server).where(Server.status == "online")),
        "servers_offline": c(select(func.count()).select_from(Server).where(Server.status == "offline")),
        "servers_pending": c(select(func.count()).select_from(Server).where(Server.status == "pending")),
        "open_alerts": c(select(func.count()).select_from(Alert).where(Alert.status == "new")),
        "open_incidents": c(select(func.count()).select_from(Incident).where(Incident.status != "resolved")),
        "system_health": "ok" if runtime.worker_alive() else "degraded",
        "queue_depth": runtime.ingest_q.qsize(),
    }


@r.get("/analytics/ml")
def analytics_ml(_: User = Depends(current_user), db: Session = Depends(get_db)):
    ev = db.scalars(select(SecurityEvent).order_by(SecurityEvent.ts.desc()).limit(5000)).all()
    buckets = Counter(min(int(e.risk // 20), 4) for e in ev)
    since = datetime.now(UTC) - timedelta(hours=24)
    trend = Counter(e.ts.strftime("%Y-%m-%d %H:00") for e in ev if e.ts >= since)
    meta = db.scalar(select(ModelMeta).where(ModelMeta.active).order_by(ModelMeta.id.desc()))
    fp = sum(1 for e in ev if e.status == "false_positive")
    reviewed = sum(1 for e in ev if e.status in ("false_positive", "resolved"))
    return {
        "risk_distribution": {f"{i * 20}-{i * 20 + 19 if i < 4 else 100}": buckets.get(i, 0) for i in range(5)},
        "categories": dict(Counter(e.category for e in ev)),
        "methods": dict(Counter(e.method for e in ev)),
        "severity": dict(Counter(e.severity for e in ev)),
        "trend": dict(sorted(trend.items())),
        "model": row(meta) if meta else None,
        "ml_predictions": db.scalar(select(func.count()).select_from(MLPrediction)) or 0,
        "review": {"reviewed": reviewed, "false_positives": fp, "false_positive_rate": round(fp / reviewed, 3) if reviewed else None},
    }


def save_model_meta(m, metrics: dict, imp: dict) -> None:
    path = ml.save(m)
    with session_scope() as s:
        s.execute(update(ModelMeta).values(active=False))
        s.add(ModelMeta(version=m.version, algorithm="IsolationForest", n_samples=metrics["n_samples"], metrics=metrics, importance=imp, path=path))


@r.post("/ml/train")
def train(req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    rows = [p.features for p in db.scalars(select(MLPrediction).order_by(MLPrediction.id.desc()).limit(20000))]
    try:
        m, metrics, imp = ml.train(rows)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    save_model_meta(m, metrics, imp)
    ml.activate(m)
    audit(db, a.username, "ml_train", m.version, req)
    return {"version": m.version, "metrics": metrics, "importance": imp}


@r.post("/ml/benchmark")
def benchmark(_: User = Depends(require("analyst"))):
    from pathlib import Path

    p = Path(__file__).resolve().parents[3] / "data" / "sample_security_logs.csv"
    if not p.exists():
        raise HTTPException(404, "Labelled sample dataset not found")
    return ml.benchmark_labeled_csv(str(p))


@r.post("/analysis/upload")
async def upload(req: Request, file: UploadFile = File(...), a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    """Legacy batch CSV analysis (preserved from the original project) with upload hardening."""
    if not (file.filename or "").lower().endswith(".csv") or file.content_type not in (
        "text/csv",
        "application/vnd.ms-excel",
        "application/octet-stream",
        "text/plain",
    ):
        raise HTTPException(415, "Only .csv files are accepted")
    limit = get_settings().max_upload_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File exceeds {get_settings().max_upload_mb} MB")
    import pandas as pd

    try:
        df = pd.read_csv(io.BytesIO(data), nrows=100_000)
        res = legacy_engine.detect_threats(df)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(422, f"Could not analyse CSV: {str(e)[:200]}") from e
    audit(db, a.username, "csv_analysis", file.filename or "", req, rows=len(res))
    top = res.sort_values("risk_score", ascending=False).head(100)
    return {"summary": legacy_engine.summarize_results(res), "top": json.loads(top.astype(str).to_json(orient="records"))}


# ------------------------------------------------------------------ system health & errors
@r.get("/health/system")
def system_health(_: User = Depends(current_user), db: Session = Depends(get_db)):
    checks: dict[str, dict] = {}
    try:
        db.execute(text("SELECT 1"))
        checks["database"] = {"ok": True}
    except Exception as e:  # noqa: BLE001
        checks["database"] = {"ok": False, "error": str(e)[:100]}
    rurl = get_settings().redis_url
    if rurl:
        try:
            import redis

            redis.Redis.from_url(rurl, socket_timeout=1).ping()
            checks["redis"] = {"ok": True}
        except Exception as e:  # noqa: BLE001
            checks["redis"] = {"ok": False, "error": type(e).__name__}
    else:
        checks["redis"] = {"ok": None, "note": "not configured"}
    checks["worker"] = {"ok": runtime.worker_alive(), "queue_depth": runtime.ingest_q.qsize()}
    checks["model"] = {"ok": ml.current() is not None, "version": getattr(ml.current(), "version", None)}
    lat = sorted(runtime.stats.api_ms)
    pct = lambda p: round(lat[int(len(lat) * p)] if lat else 0, 1)  # noqa: E731
    return {
        "checks": checks,
        "resources": {"cpu": psutil.cpu_percent(), "mem": psutil.virtual_memory().percent, "disk": psutil.disk_usage("/").percent},
        "api_ms": {"p50": pct(0.5), "p95": pct(min(0.95, 0.999)), "samples": len(lat)},
        "ws_clients": runtime.stats.ws_clients,
        "ingest": {"processed": runtime.stats.processed, "failed": runtime.stats.failed, "rejected": runtime.stats.rejected},
        "uptime_s": round(time.time() - runtime.stats.start),
        "errors_open": db.scalar(select(func.count()).select_from(AppError).where(AppError.status != "resolved")),
    }


@r.get("/health/errors")
def app_errors(
    p: PageParams = Depends(),
    status: str | None = None,
    q: str | None = Query(None, max_length=100),
    _: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    qq = select(AppError)
    if status:
        qq = qq.where(AppError.status == status)
    if q:
        qq = qq.where(or_(AppError.message.contains(q, autoescape=True), AppError.kind.contains(q, autoescape=True)))
    return paginate(db, qq.order_by(AppError.last_seen.desc()), p, lambda x: row(x))


@r.post("/health/errors/{eid}/{action}")
def error_action(eid: str, action: str, req: Request, a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    if action not in ("acknowledge", "resolve"):
        raise HTTPException(404, "Unknown action")
    e = db.get(AppError, eid) or _404()
    e.status = "acknowledged" if action == "acknowledge" else "resolved"
    audit(db, a.username, f"error_{action}", eid, req)
    return row(e)


# ------------------------------------------------------------------ secure analytics
@r.post("/secure/encrypt")
def sec_encrypt(body: TextIn, req: Request, a: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    audit(db, a.username, "encrypt", "", req, chars=len(body.text))
    return {"token": encrypt_text(body.text)}


@r.post("/secure/decrypt")
def sec_decrypt(body: TextIn, req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    audit(db, a.username, "decrypt", "", req)
    try:
        return {"text": decrypt_text(body.text.strip())}
    except ValueError as e:
        db.commit()
        raise HTTPException(400, str(e)) from e


@r.get("/audit")
def audit_log(p: PageParams = Depends(), actor: str | None = None, _: User = Depends(require("admin")), db: Session = Depends(get_db)):
    q = select(AuditLog)
    if actor:
        q = q.where(AuditLog.actor == actor)
    return paginate(db, q.order_by(AuditLog.id.desc()), p, lambda x: row(x))


# ------------------------------------------------------------------ topology (real entities only)
@r.get("/topology")
def topology(_: User = Depends(current_user), db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(hours=24)
    srvs = [_srv(s, db) for s in db.scalars(select(Server))]
    ev = db.execute(
        select(SecurityEvent.src_ip, SecurityEvent.server_id, func.max(SecurityEvent.risk), func.count(), func.max(SecurityEvent.id))
        .where(SecurityEvent.ts >= since, SecurityEvent.src_ip.is_not(None), SecurityEvent.status != "false_positive")
        .group_by(SecurityEvent.src_ip, SecurityEvent.server_id)
        .order_by(func.max(SecurityEvent.risk).desc())
        .limit(40)
    ).all()
    return {"servers": srvs, "links": [{"src_ip": a, "server_id": b, "risk": c, "count": n, "event_id": e} for a, b, c, n, e in ev]}


# ------------------------------------------------------------------ demo
@r.post("/demo/seed", status_code=202)
def demo_seed(req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    if not get_settings().demo_mode:
        raise HTTPException(403, "Demo mode disabled (SENTINELX_DEMO_MODE=false)")
    audit(db, a.username, "demo_seed", "", req)
    db.commit()
    threading.Thread(target=demo.run_demo, daemon=True).start()
    return {"status": "seeding", "note": "Synthetic events are replayed through the real pipeline; servers are flagged is_demo."}


# ------------------------------------------------------------------ websocket
ws_router = APIRouter()


@ws_router.websocket("/api/v1/ws/live")
async def ws_live(ws: WebSocket):
    """First client message must be {"token": "<JWT>"} (keeps tokens out of URLs/logs)."""
    await ws.accept()
    try:
        auth = json.loads(await asyncio.wait_for(ws.receive_text(), 5))
        with session_scope() as s:
            deps.user_from_token(auth.get("token"), s)
    except Exception:  # noqa: BLE001
        await ws.close(code=4401)
        return
    q = runtime.hub.subscribe()
    runtime.stats.ws_clients += 1
    await ws.send_text(json.dumps({"type": "hello", "data": {}}))
    try:
        while True:
            await ws.send_text(await q.get())
    except (WebSocketDisconnect, RuntimeError):
        pass
    except Exception as e:  # noqa: BLE001
        runtime.capture_error("WebSocketError", str(e), "ws_live")
    finally:
        runtime.hub.unsubscribe(q)
        runtime.stats.ws_clients -= 1
