"""AGENT 3 - Unified Application Intelligence. Correlates frontend/API/auth/backend/database events by request/trace/job IDs,
supervises the other agents and the Ghost delivery path, and produces a unified timeline and consolidated report.
It only READS and REPORTS: deterministic controls enforce; it never grants itself permissions or executes containment."""

import threading
import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select

from ..models import AgentState, AppEvent, DbChangeEvent, GhostOutbox, SecurityEvent, session_scope
from . import pipeline

AGENT = "unified-agent"
_reported: dict[str, float] = {}


def _once(key: str, ttl: float = 900) -> bool:
    now = time.time()
    for k in [k for k, v in _reported.items() if now - v > ttl]:
        _reported.pop(k, None)
    if key in _reported:
        return False
    _reported[key] = now
    return True


def agent_status(st: AgentState | None) -> tuple[str, str]:
    if not st or not st.last_heartbeat:
        return "unavailable", "never reported"
    age = (datetime.now(UTC) - st.last_heartbeat).total_seconds()
    return (
        ("healthy", f"heartbeat {round(age)}s ago")
        if age < 60
        else (("degraded", f"heartbeat {round(age)}s ago") if age < 180 else ("unavailable", f"no heartbeat for {round(age)}s"))
    )


def correlate() -> list[str]:
    out: list[str] = []
    now = datetime.now(UTC)
    with session_scope() as s:
        # 1. database changes with no request, job or actor context => made outside normal application flow
        for c in s.scalars(
            select(DbChangeEvent).where(
                DbChangeEvent.ts >= now - timedelta(minutes=5),
                DbChangeEvent.source == "cdc",
                DbChangeEvent.request_id.is_(None),
                DbChangeEvent.job_exec_id.is_(None),
                DbChangeEvent.actor.is_(None),
            )
        ):
            if _once(f"orphan:{c.event_id}"):
                pipeline.finding(
                    AGENT,
                    "uncorrelated_db_change",
                    "HIGH",
                    {"table": c.table_name, "op": c.op, "pk": c.pk, "db_event": c.event_id, "note": "no request, job or actor context"},
                    resource=c.table_name,
                    verified=True,
                )
                out.append("uncorrelated_db_change")
        # 2. other agents / pipelines alive?
        for name in ("db-agent", "backend-agent"):
            status, why = agent_status(s.get(AgentState, name))
            if status != "healthy" and _once(f"agent:{name}:{status}", 600):
                pipeline.finding(
                    AGENT,
                    "agent_failure",
                    "HIGH",
                    {"agent": name, "status": status, "detail": why, "note": "monitoring coverage reduced; not proof of safety"},
                    resource=name,
                )
                out.append("agent_failure")
        pend = s.scalar(select(func.count()).select_from(GhostOutbox).where(GhostOutbox.state == "pending")) or 0
        old = s.scalar(select(func.min(GhostOutbox.created)).where(GhostOutbox.state == "pending"))
        if pipeline.configured() and (pend > 200 or (old and (now - old).total_seconds() > 300)) and _once("ghost-backlog", 600):
            pipeline.finding(
                AGENT,
                "ghost_delivery_degraded",
                "HIGH",
                {"pending": pend, "oldest_pending_s": round((now - old).total_seconds()) if old else 0, "last_error": pipeline.stats["ghost_error"]},
            )
            out.append("ghost_delivery_degraded")
        if not pipeline.configured() and _once("ghost-unconfigured", 3600):
            pipeline.finding(
                AGENT, "ghost_not_configured", "MEDIUM", {"note": "independent evidence service is not configured: security events are stored locally only"}
            )
        if pipeline.stats["dropped"] and _once(f"drop:{pipeline.stats['dropped']}", 600):
            pipeline.finding(AGENT, "logging_pipeline_degraded", "HIGH", {"dropped_events": pipeline.stats["dropped"]})
            out.append("logging_pipeline_degraded")
        # 3. cross-layer: burst of failed logins followed by a privilege change
        w = now - timedelta(minutes=10)
        fails = s.scalar(select(func.count()).select_from(AppEvent).where(AppEvent.ts >= w, AppEvent.event_type == "auth_failure")) or 0
        priv = s.scalars(select(AppEvent).where(AppEvent.ts >= w, AppEvent.event_type == "privilege_change")).first()
        if fails >= 5 and priv and _once(f"xlayer:{priv.event_id}"):
            pipeline.finding(
                AGENT,
                "cross_layer_anomaly",
                "HIGH",
                {"failed_logins_10m": fails, "privilege_event": priv.event_id, "note": "authentication failures followed by a privilege change"},
                verified=False,
            )
            out.append("cross_layer_anomaly")
        # 4. API 5xx cluster
        e5 = (
            s.scalar(
                select(func.count())
                .select_from(AppEvent)
                .where(AppEvent.ts >= now - timedelta(minutes=5), AppEvent.component == "api", AppEvent.event_type == "request_5xx")
            )
            or 0
        )
        if e5 >= 10 and _once(f"5xx:{int(time.time() // 300)}", 300):
            pipeline.finding(AGENT, "api_error_cluster", "MEDIUM", {"errors_5m": e5})
            out.append("api_error_cluster")
        st = s.get(AgentState, AGENT) or AgentState(name=AGENT)
        s.add(st)
        st.status, st.last_heartbeat = "running", now
    return out


def timeline(since: datetime, limit: int = 200) -> list[dict]:
    with session_scope() as s:
        rows = [
            {
                "ts": e.ts,
                "kind": "app",
                "component": e.component,
                "type": e.event_type,
                "severity": e.severity,
                "request_id": e.request_id,
                "text": e.message or e.resource,
                "id": e.event_id,
            }
            for e in s.scalars(select(AppEvent).where(AppEvent.ts >= since).order_by(AppEvent.ts.desc()).limit(limit))
        ]
        rows += [
            {
                "ts": c.ts,
                "kind": "database",
                "component": "database",
                "type": f"{c.table_name}.{c.op}",
                "severity": "INFO" if c.verification == "committed" else "HIGH",
                "request_id": c.request_id,
                "text": f"{c.op} {c.table_name} {c.pk}",
                "id": c.event_id,
            }
            for c in s.scalars(select(DbChangeEvent).where(DbChangeEvent.ts >= since).order_by(DbChangeEvent.ts.desc()).limit(limit))
        ]
        rows += [
            {
                "ts": e.ts,
                "kind": "detection",
                "component": "ml/rules",
                "type": e.category,
                "severity": e.severity.upper(),
                "request_id": None,
                "text": e.explanation[:200],
                "id": e.id,
            }
            for e in s.scalars(select(SecurityEvent).where(SecurityEvent.ts >= since).order_by(SecurityEvent.ts.desc()).limit(limit))
        ]
    return sorted(rows, key=lambda r: r["ts"], reverse=True)[:limit]


def loop(stop: threading.Event) -> None:
    while not stop.wait(60):
        pipeline.beats[AGENT] = time.time()
        try:
            correlate()
        except Exception as ex:  # noqa: BLE001
            pipeline.finding(AGENT, "agent_error", "HIGH", {"error": str(ex)[:150]})
