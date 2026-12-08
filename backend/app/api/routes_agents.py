"""Security Overview, Log Intelligence modules A/B, Agents Control Center, frontend telemetry, signed containment endpoint."""

import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Literal

import psutil
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from ..agents import backend_agent, control, db_agent, pipeline, unified_agent
from ..models import (
    AgentState,
    Alert,
    AppEvent,
    DbBaseline,
    DbChangeEvent,
    GhostOutbox,
    Incident,
    JobExecution,
    ScheduledJob,
    ScheduledTask,
    SecurityEvent,
    Server,
    User,
    get_db,
)
from ..services import runtime
from .deps import PageParams, audit, current_user, limiter, paginate, require, row

r = APIRouter(prefix="/api/v1")
internal = APIRouter()
SEVS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RANK = {"healthy": 0, "degraded": 1, "unknown": 1, "unavailable": 2}


def comp(status: str, reason: str, **kw) -> dict:
    return {"status": status, "reason": reason, **kw}


# ------------------------------------------------------------------ Security Overview (real telemetry only)
@r.get("/security/overview")
def security_overview(_: User = Depends(current_user), db: Session = Depends(get_db)):
    now = datetime.now(UTC)
    d24 = now - timedelta(hours=24)
    cnt = lambda q: db.scalar(q) or 0  # noqa: E731
    mins = db_agent.interval_minutes()
    comps: dict[str, dict] = {}
    err5 = cnt(select(func.count()).select_from(AppEvent).where(AppEvent.ts >= now - timedelta(minutes=15), AppEvent.event_type == "request_5xx"))
    comps["backend"] = (
        comp("unavailable", "ingest worker not running")
        if not runtime.worker_alive()
        else (comp("degraded", f"{err5} API 5xx in last 15 min") if err5 >= 5 else comp("healthy", "worker alive"))
    )
    try:
        db.execute(text("SELECT 1"))
        st = db.get(AgentState, "db-agent")
        age = (now - st.last_run).total_seconds() / 60 if st and st.last_run else None
        comps["database"] = (
            comp("unknown", "no reconciliation has run yet")
            if age is None
            else (
                comp("degraded", f"last reconciliation {age:.0f} min ago (interval {mins})")
                if age > mins * 2 + 5
                else comp("healthy", f"reconciled {age:.0f} min ago", last_reconcile=st.last_run)
            )
        )
    except Exception as e:  # noqa: BLE001
        comps["database"] = comp("unavailable", f"query failed: {type(e).__name__}")
    try:
        res = {"cpu": psutil.cpu_percent(), "mem": psutil.virtual_memory().percent, "disk": psutil.disk_usage("/").percent}
        hot = [k for k, v in res.items() if v >= 90]
        comps["infrastructure"] = comp("degraded", f"high utilisation: {', '.join(hot)}", **res) if hot else comp("healthy", "resources within limits", **res)
    except Exception as e:  # noqa: BLE001
        comps["infrastructure"] = comp("unavailable", f"telemetry failed: {type(e).__name__}")
    for name, label in (("db-agent", "agent_db"), ("backend-agent", "agent_backend"), ("unified-agent", "agent_unified")):
        s_, why = unified_agent.agent_status(db.get(AgentState, name))
        comps[label] = comp(s_, why)
    comps["logging_pipeline"] = (
        comp("unavailable", "writer thread down")
        if not pipeline.writer_alive()
        else (comp("degraded", f"{pipeline.stats['dropped']} events dropped") if pipeline.stats["dropped"] else comp("healthy", "events persisted"))
    )
    gs = pipeline.ghost_status()
    comps["ghost"] = comp(
        gs["state"], gs.get("reason") or "independent service verified", last_verify=(gs.get("last_verify") or {}).get("ok"), head_seq=gs.get("head_seq")
    )
    pend = cnt(select(func.count()).select_from(GhostOutbox).where(GhostOutbox.state == "pending"))
    comps["ghost"]["pending_delivery"] = pend
    tot, online = cnt(select(func.count()).select_from(Server)), cnt(select(func.count()).select_from(Server).where(Server.status == "online"))
    comps["monitoring_coverage"] = (
        comp("unknown", "no servers registered")
        if not tot
        else (
            comp("healthy", f"{online}/{tot} collectors online")
            if online == tot
            else comp("degraded", f"{tot - online}/{tot} collectors not online", online=online, total=tot)
        )
    )
    worst = max(comps.values(), key=lambda c: RANK[c["status"]])["status"]
    issues = [f"{k}: {v['reason']}" for k, v in comps.items() if v["status"] != "healthy"]
    ev = lambda **w: cnt(select(func.count()).select_from(AppEvent).where(AppEvent.ts >= d24, *[getattr(AppEvent, k) == v for k, v in w.items()]))  # noqa: E731
    changes = dict(db.execute(select(DbChangeEvent.op, func.count()).where(DbChangeEvent.ts >= d24).group_by(DbChangeEvent.op)).all())
    trend: Counter = Counter()
    for t, sv in db.execute(select(AppEvent.ts, AppEvent.severity).where(AppEvent.ts >= d24, AppEvent.severity != "INFO")):
        trend[(t.strftime("%m-%d %H:00"), sv)] += 1
    return {
        "generated_at": now,
        "overall": {
            "status": worst,
            "issues": issues,
            "note": "Worst component state; not a security score. 'unknown/unavailable' means telemetry is missing, never 'safe'.",
        },
        "components": comps,
        "metrics": {
            "failed_auth_24h": ev(event_type="auth_failure"),
            "api_5xx_24h": ev(event_type="request_5xx"),
            "api_4xx_24h": ev(event_type="request_4xx"),
            "db_changes_24h": changes,
            "db_anomalies_24h": cnt(
                select(func.count()).select_from(AppEvent).where(AppEvent.ts >= d24, AppEvent.component == "agent", AppEvent.severity.in_(["HIGH", "CRITICAL"]))
            ),
            "active_threats": cnt(select(func.count()).select_from(SecurityEvent).where(SecurityEvent.status.in_(["open", "investigating"]))),
            "critical_alerts": cnt(select(func.count()).select_from(Alert).where(Alert.severity == "critical", Alert.status != "resolved")),
            "open_incidents": cnt(select(func.count()).select_from(Incident).where(Incident.status != "resolved")),
        },
        "recent_findings": [
            row(e, "detail") | {"detail": e.detail}
            for e in db.scalars(
                select(AppEvent).where(AppEvent.component.in_(["agent", "control"]), AppEvent.severity != "INFO").order_by(AppEvent.id.desc()).limit(15)
            )
        ],
        "incident_history": [row(i) for i in db.scalars(select(Incident).order_by(Incident.created_at.desc()).limit(8))],
        "trend": [{"hour": h, "severity": sv, "count": n} for (h, sv), n in sorted(trend.items())],
    }


# ------------------------------------------------------------------ Module A: backend & database operational intelligence
def _ts_filters(q, model, since, until):
    if since:
        q = q.where(model.ts >= since)
    if until:
        q = q.where(model.ts <= until)
    return q


@r.get("/ops/db-changes")
def ops_db_changes(
    p: PageParams = Depends(),
    table: str | None = None,
    op: str | None = None,
    request_id: str | None = None,
    source: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    _: User = Depends(require("analyst")),
    db: Session = Depends(get_db),
):
    q = select(DbChangeEvent)
    for col, v in ((DbChangeEvent.table_name, table), (DbChangeEvent.op, op), (DbChangeEvent.request_id, request_id), (DbChangeEvent.source, source)):
        if v:
            q = q.where(col == v)
    return paginate(db, _ts_filters(q, DbChangeEvent, since, until).order_by(DbChangeEvent.id.desc()), p, lambda x: row(x))


@r.get("/ops/backend-events")
def ops_backend(
    p: PageParams = Depends(),
    component: Literal["api", "auth", "backend", "job", "agent", "control"] | None = None,
    severity: str | None = None,
    q: str | None = Query(None, max_length=100),
    since: datetime | None = None,
    until: datetime | None = None,
    _: User = Depends(require("analyst")),
    db: Session = Depends(get_db),
):
    qq = select(AppEvent).where(AppEvent.component.in_(["api", "auth", "backend", "job", "agent", "control", "database"]))
    if component:
        qq = qq.where(AppEvent.component == component)
    if severity:
        qq = qq.where(AppEvent.severity == severity.upper())
    if q:
        qq = qq.where(
            or_(AppEvent.message.contains(q, autoescape=True), AppEvent.event_type.contains(q, autoescape=True), AppEvent.resource.contains(q, autoescape=True))
        )
    return paginate(db, _ts_filters(qq, AppEvent, since, until).order_by(AppEvent.id.desc()), p, lambda x: row(x))


@r.get("/ops/db-inventory")
def ops_inventory(live: bool = False, _: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    from .. import models

    base = db.scalars(select(DbBaseline).order_by(DbBaseline.id.desc())).first()
    return {
        "baseline": row(base, "inventory") if base else None,
        "inventory": db_agent.inventory(models.get_engine()) if live or not base else base.inventory,
        "baselines": [row(b, "inventory") for b in db.scalars(select(DbBaseline).order_by(DbBaseline.id.desc()).limit(10))],
    }


@r.get("/ops/jobs")
def ops_jobs(_: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    return {
        "jobs": [row(j) for j in db.scalars(select(ScheduledJob))],
        "executions": [row(e) for e in db.scalars(select(JobExecution).order_by(JobExecution.started.desc()).limit(50))],
        "tasks": [row(t, "signature") for t in db.scalars(select(ScheduledTask).order_by(ScheduledTask.run_at.desc()).limit(50))],
    }


# ------------------------------------------------------------------ Module B: unified application log intelligence
@r.get("/unified/logs")
def unified_logs(
    p: PageParams = Depends(),
    component: str | None = None,
    severity: str | None = None,
    request_id: str | None = None,
    trace_id: str | None = None,
    q: str | None = Query(None, max_length=100),
    since: datetime | None = None,
    until: datetime | None = None,
    _: User = Depends(require("analyst")),
    db: Session = Depends(get_db),
):
    qq = select(AppEvent)
    for col, v in ((AppEvent.component, component), (AppEvent.request_id, request_id), (AppEvent.trace_id, trace_id)):
        if v:
            qq = qq.where(col == v)
    if severity:
        qq = qq.where(AppEvent.severity == severity.upper())
    if q:
        qq = qq.where(or_(AppEvent.message.contains(q, autoescape=True), AppEvent.event_type.contains(q, autoescape=True)))
    return paginate(db, _ts_filters(qq, AppEvent, since, until).order_by(AppEvent.id.desc()), p, lambda x: row(x))


@r.get("/unified/trace/{rid}")
def unified_trace(rid: str, req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    """Controlled cross-system investigation: everything sharing a request or trace id across frontend, API, backend and database (admin; audited)."""
    audit(db, a.username, "trace_lookup", rid[:64], req)
    ev = db.scalars(select(AppEvent).where(or_(AppEvent.request_id == rid, AppEvent.trace_id == rid)).order_by(AppEvent.id)).all()
    ch = db.scalars(select(DbChangeEvent).where(or_(DbChangeEvent.request_id == rid, DbChangeEvent.trace_id == rid)).order_by(DbChangeEvent.id)).all()
    items = sorted(
        [{"ts": e.ts, "layer": e.component, "type": e.event_type, "severity": e.severity, "text": e.message, "id": e.event_id} for e in ev]
        + [
            {
                "ts": c.ts,
                "layer": "database",
                "type": f"{c.table_name}.{c.op}",
                "severity": "INFO",
                "text": f"{c.op} {c.table_name} {c.pk} by {c.actor}",
                "id": c.event_id,
            }
            for c in ch
        ],
        key=lambda x: x["ts"],
    )
    return {"id": rid, "layers": sorted({i["layer"] for i in items}), "items": items}


@r.get("/unified/timeline")
def unified_timeline(hours: int = Query(24, ge=1, le=168), limit: int = Query(200, le=500), _: User = Depends(require("analyst"))):
    return unified_agent.timeline(datetime.now(UTC) - timedelta(hours=hours), limit)


@r.get("/unified/report")
def unified_report(hours: int = Query(24, ge=1, le=168), _: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(hours=hours)
    by = db.execute(
        select(AppEvent.component, AppEvent.severity, func.count()).where(AppEvent.ts >= since).group_by(AppEvent.component, AppEvent.severity)
    ).all()
    top = db.execute(
        select(AppEvent.event_type, func.count())
        .where(AppEvent.ts >= since, AppEvent.severity.in_(["MEDIUM", "HIGH", "CRITICAL"]))
        .group_by(AppEvent.event_type)
        .order_by(func.count().desc())
        .limit(10)
    ).all()
    return {
        "window_hours": hours,
        "by_component_severity": [{"component": c, "severity": s, "count": n} for c, s, n in by],
        "top_findings": [{"type": t, "count": n} for t, n in top],
        "agents": {a.name: {"status": unified_agent.agent_status(a)[0], "last_run": a.last_run} for a in db.scalars(select(AgentState))},
        "ghost": {k: v for k, v in pipeline.ghost_status().items() if k != "sources"},
    }


# ------------------------------------------------------------------ Agents control center
class SettingsIn(BaseModel):
    reconcile_minutes: int = Field(ge=5, le=1440)


class TaskIn(BaseModel):
    handler: str = Field(max_length=64)
    params: dict = {}
    run_at: datetime


@r.get("/agents")
def agents(_: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    out = {}
    for a in db.scalars(select(AgentState)):
        s_, why = unified_agent.agent_status(a)
        out[a.name] = {"status": s_, "detail": why, "last_run": a.last_run, "last_heartbeat": a.last_heartbeat}
    return {
        "agents": out,
        "settings": {"reconcile_minutes": db_agent.interval_minutes()},
        "ghost": pipeline.ghost_status(),
        "outbox": {
            "pending": db.scalar(select(func.count()).select_from(GhostOutbox).where(GhostOutbox.state == "pending")),
            "last_error": pipeline.stats["ghost_error"],
            "sent": pipeline.stats["sent"],
        },
        "containment": {k: control.state[k] for k in ("frozen", "ingest_isolated", "isolated_collectors")},
        "pipeline": {"dropped": pipeline.stats["dropped"], "writer_alive": pipeline.writer_alive()},
    }


@r.put("/agents/settings")
def agent_settings(body: SettingsIn, req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    from ..models import Setting

    old = db_agent.interval_minutes()
    s = db.get(Setting, "reconcile_minutes") or Setting(key="reconcile_minutes", value="0")
    s.value = str(body.reconcile_minutes)
    db.add(s)
    audit(db, a.username, "agent_settings", "reconcile_minutes", req, old=old, new=body.reconcile_minutes)
    pipeline.app_event(
        "control",
        "agent_settings_changed",
        "MEDIUM",
        f"reconcile interval {old} -> {body.reconcile_minutes} min",
        "reconcile_minutes",
        ghost="app",
        actor=a.username,
    )
    return {"reconcile_minutes": body.reconcile_minutes}


@r.post("/agents/db/reconcile")
def reconcile_now(req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    audit(db, a.username, "db_reconcile_manual", "", req)
    db.commit()
    return db_agent.reconcile("manual")


@r.post("/agents/db/baseline/accept")
def accept_baseline(req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    audit(db, a.username, "db_baseline_accept", "", req)
    db.commit()
    return db_agent.accept_baseline(a.username)


@r.post("/agents/tasks", status_code=201)
def create_task(body: TaskIn, req: Request, a: User = Depends(require("admin")), db: Session = Depends(get_db)):
    try:
        t = backend_agent.schedule_task(body.handler, body.params, body.run_at, a.username)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    audit(db, a.username, "task_schedule", t["id"], req, handler=body.handler)
    return t


@r.get("/agents/tasks/{tid}")
def task_detail(tid: str, _: User = Depends(require("analyst")), db: Session = Depends(get_db)):
    t = db.get(ScheduledTask, tid) or deps_404()
    ex = [row(e) for e in db.scalars(select(JobExecution).where(JobExecution.id == t.exec_id))] if t.exec_id else []
    ch = [row(c) for c in db.scalars(select(DbChangeEvent).where(DbChangeEvent.job_exec_id == t.exec_id))] if t.exec_id else []
    ev = [row(e) for e in db.scalars(select(AppEvent).where(AppEvent.resource == tid).order_by(AppEvent.id))]
    return {"task": row(t, "signature"), "execution": ex, "database_modifications": ch, "related_events": ev}


def deps_404():
    raise HTTPException(404, "Not found")


@r.get("/ghost/status")
def ghost_status(_: User = Depends(require("admin"))):
    return pipeline.ghost_status()


# ------------------------------------------------------------------ frontend telemetry
class FrontendEvent(BaseModel):
    type: Literal["error", "unhandled_rejection", "navigation", "api_error"]
    message: str = Field(default="", max_length=500)
    route: str = Field(default="", max_length=100)
    client_request_id: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9-]*$")


class FrontendBatch(BaseModel):
    events: list[FrontendEvent] = Field(max_length=20)


@r.post("/telemetry/frontend", status_code=202)
def frontend_telemetry(body: FrontendBatch, u: User = Depends(current_user)):
    if not limiter.allow("fe:" + u.username, 60):
        raise HTTPException(429, "Too many telemetry events")
    for e in body.events:
        pipeline.app_event(
            "frontend",
            f"fe_{e.type}",
            "LOW" if e.type != "navigation" else "INFO",
            e.message,
            e.route,
            {"client_request_id": e.client_request_id},
            actor=u.username,
        )
    return {"accepted": len(body.events)}


# ------------------------------------------------------------------ signed containment endpoint (Ghost -> app)
@internal.post("/internal/control", include_in_schema=False)
async def internal_control(request: Request):
    body = await request.body()
    try:
        return control.verify_and_apply(body, request.headers.get("X-Ghost-Timestamp", ""), request.headers.get("X-Ghost-Signature", ""))
    except PermissionError as e:
        raise HTTPException(401, str(e)) from None
    except ValueError as e:
        raise HTTPException(400, str(e)) from None


_ = time  # keep import used for future rate calcs
