"""AGENT 2 - Backend Security & Operational. Persistent audit of jobs, delayed tasks and execution; service lifecycle;
dependency/config change detection. Delayed tasks are HMAC-signed at creation: a row inserted/edited by raw SQL fails verification
and is never executed (and is reported as CRITICAL). Evidence is kept indefinitely in the DB and mirrored to Ghost.
No system can predict unknown future vulnerabilities - the goal is to preserve execution evidence and flag anomalies when they occur."""

import hashlib
import importlib.metadata
import json
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from ..core import security
from ..core.config import get_settings
from ..models import AgentState, Incident, JobExecution, ScheduledJob, ScheduledTask, session_scope
from . import context as cx
from . import pipeline

AGENT = "backend-agent"
DELAY_TOLERANCE = timedelta(minutes=2)


def canon(o) -> str:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str)


# ---------------- job registry & execution audit
def register_job(name: str, kind: str, schedule: str, config: dict, created_by: str = "system") -> None:
    h = hashlib.sha256(canon(config).encode()).hexdigest()
    with session_scope() as s:
        j = s.get(ScheduledJob, name)
        if not j:
            s.add(ScheduledJob(name=name, kind=kind, schedule=schedule, config_hash=h, created_by=created_by))
            pipeline.finding(
                AGENT, "job_registered", "INFO", {"job": name, "kind": kind, "schedule": schedule, "created_by": created_by}, resource=name, verified=True
            )
        elif j.config_hash != h or j.schedule != schedule:
            pipeline.finding(
                AGENT,
                "job_config_changed",
                "MEDIUM",
                {"job": name, "old_schedule": j.schedule, "new_schedule": schedule, "hash_changed": j.config_hash != h},
                resource=name,
                verified=True,
            )
            j.config_hash, j.schedule, j.updated_at = h, schedule, datetime.now(UTC)


@contextmanager
def job_run(name: str, registered_ok: bool = False):
    """Record every execution (start, finish, result). Executing an unregistered/disabled job is blocked and reported."""
    with session_scope() as s:
        j = s.get(ScheduledJob, name)
        ok = registered_ok or bool(j and j.enabled)
        ex = JobExecution(job_name=name, registered=ok)
        s.add(ex)
        s.flush()
        eid = ex.id
    if not ok:
        pipeline.finding(AGENT, "unregistered_job_execution", "HIGH", {"job": name}, resource=name, verified=True)
        with session_scope() as s:
            e = s.get(JobExecution, eid)
            e.status, e.finished = "blocked", datetime.now(UTC)
        raise PermissionError(f"job '{name}' is not registered/enabled")
    tok = cx.job_exec_id.set(eid)
    out: dict = {"result": {}}
    try:
        yield out
        status = "ok"
    except Exception as ex:
        status = "failed"
        out["result"] = {"error": str(ex)[:200]}
        pipeline.finding(AGENT, "job_failed", "MEDIUM", {"job": name, "error": str(ex)[:150]}, resource=name)
        raise
    finally:
        cx.job_exec_id.reset(tok)
        with session_scope() as s:
            e = s.get(JobExecution, eid)
            e.status, e.finished, e.result = status, datetime.now(UTC), out["result"]
    return


# ---------------- delayed tasks (allow-listed handlers only)
def _h_open_review(params: dict) -> dict:
    with session_scope() as s:
        i = Incident(title=str(params.get("title", "Scheduled review"))[:200], severity="low", created_by="scheduled-task")
        s.add(i)
        s.flush()
        return {"incident_id": i.id}


def _h_retention(_p: dict) -> dict:
    from ..services import runtime

    return runtime.apply_retention()


def _h_reconcile(_p: dict) -> dict:
    from . import db_agent

    return db_agent.reconcile("task")


HANDLERS = {"open_review_incident": _h_open_review, "retention_cleanup": _h_retention, "db_reconcile": _h_reconcile, "noop": lambda _p: {"ok": True}}


def _sig(tid: str, handler: str, params: dict, run_at: datetime, by: str) -> str:
    return security.sign_blob(f"{tid}|{handler}|{canon(params)}|{run_at.astimezone(UTC).replace(tzinfo=None).isoformat()}|{by}")


def schedule_task(handler: str, params: dict, run_at: datetime, created_by: str) -> dict:
    if handler not in HANDLERS:
        raise ValueError(f"handler not allowed (allowed: {', '.join(HANDLERS)})")
    if len(canon(params)) > 2000:
        raise ValueError("params too large")
    tid = uuid.uuid4().hex
    with session_scope() as s:
        s.add(
            ScheduledTask(
                id=tid, handler=handler, params=params, run_at=run_at, created_by=created_by, signature=_sig(tid, handler, params, run_at, created_by)
            )
        )
    pipeline.finding(
        AGENT,
        "task_scheduled",
        "LOW",
        {"task_id": tid, "handler": handler, "run_at": run_at.isoformat(), "created_by": created_by},
        resource=tid,
        verified=True,
    )
    return {"id": tid, "handler": handler, "run_at": run_at.isoformat()}


def run_due_tasks() -> int:
    n = 0
    with session_scope() as s:
        due = [
            t.id
            for t in s.scalars(
                select(ScheduledTask)
                .where(ScheduledTask.status == "pending", ScheduledTask.run_at <= datetime.now(UTC))
                .order_by(ScheduledTask.run_at)
                .limit(20)
            )
        ]
    for tid in due:
        with session_scope() as s:
            t = s.get(ScheduledTask, tid)
            valid = security.const_eq(t.signature, _sig(t.id, t.handler, t.params or {}, t.run_at, t.created_by)) and t.handler in HANDLERS
            if not valid:
                t.status, t.executed_at = "rejected", datetime.now(UTC)
                pipeline.finding(
                    AGENT,
                    "forged_scheduled_task",
                    "CRITICAL",
                    {
                        "task_id": tid,
                        "handler": t.handler,
                        "created_by": t.created_by,
                        "note": "signature invalid: task created or edited outside the application",
                    },
                    resource=tid,
                    verified=True,
                )
                continue
            handler, params, run_at = t.handler, dict(t.params or {}), t.run_at
        late = datetime.now(UTC) - run_at
        eid: str | None = None
        result: dict = {}
        try:
            with job_run("scheduled-task", registered_ok=True) as run:
                res = HANDLERS[handler](params)
                run["result"] = {"task_id": tid, "handler": handler, "outcome": res}
                eid = cx.job_exec_id.get()
            status, result = "done", {"outcome": res}
        except Exception as ex:  # noqa: BLE001
            status, result, eid = "failed", {"error": str(ex)[:200]}, None
        with session_scope() as s:
            t = s.get(ScheduledTask, tid)
            t.status, t.executed_at, t.exec_id, t.result = status, datetime.now(UTC), eid, result
        sev = "MEDIUM" if late > timedelta(minutes=30) else ("LOW" if late > DELAY_TOLERANCE else "INFO")
        pipeline.finding(
            AGENT,
            "task_executed" if sev == "INFO" else "delayed_execution",
            sev,
            {"task_id": tid, "handler": handler, "status": status, "late_seconds": round(late.total_seconds())},
            resource=tid,
            verified=True,
        )
        n += 1
    return n


# ---------------- lifecycle, dependencies, configuration
def deps_hash() -> str:
    return hashlib.sha256(
        "\n".join(sorted(f"{d.metadata['Name'].lower()}=={d.version}" for d in importlib.metadata.distributions() if d.metadata["Name"])).encode()
    ).hexdigest()


def config_hash() -> str:
    d = get_settings().model_dump()
    for k in ("secret_key", "fernet_keys", "admin_password", "ghost_secrets", "ghost_status_token", "control_secret", "database_url", "redis_url"):
        d.pop(k, None)
    return hashlib.sha256(canon(d).encode()).hexdigest()


def startup() -> None:
    boot = uuid.uuid4().hex[:12]
    with session_scope() as s:
        st = s.get(AgentState, AGENT) or AgentState(name=AGENT)
        s.add(st)
        det = dict(st.detail or {})
        if det.get("boot_id") and not det.get("clean_stop"):
            pipeline.finding(
                AGENT,
                "unclean_shutdown",
                "MEDIUM",
                {"previous_boot": det["boot_id"], "note": "previous run ended without a clean stop (crash, kill, or power loss)"},
                verified=True,
            )
        for key, cur, etype in (("deps_hash", deps_hash(), "dependency_change"), ("config_hash", config_hash(), "config_change")):
            if det.get(key) and det[key] != cur:
                pipeline.finding(AGENT, etype, "MEDIUM", {"previous": det[key][:12], "current": cur[:12]}, verified=True)
            det[key] = cur
        det.update(boot_id=boot, clean_stop=False)
        st.detail, st.status, st.last_heartbeat = det, "running", datetime.now(UTC)
    pipeline.finding(AGENT, "service_start", "INFO", {"boot_id": boot}, verified=True)
    for name, kind, sched in (
        ("db-reconcile", "agent", "every N min (settings)"),
        ("retention", "maintenance", "hourly"),
        ("scheduled-task", "task-runner", "per task"),
        ("ingest-worker", "service", "continuous"),
        ("collector-watchdog", "service", "15s"),
    ):
        register_job(name, kind, sched, {"name": name})


def shutdown() -> None:
    with session_scope() as s:
        st = s.get(AgentState, AGENT)
        if st:
            st.detail = {**(st.detail or {}), "clean_stop": True}
    pipeline.finding(AGENT, "service_stop", "INFO", {"note": "clean shutdown"}, verified=True)


def loop(stop: threading.Event) -> None:
    last_dep = time.time()
    while not stop.wait(15):
        pipeline.beats[AGENT] = time.time()
        try:
            run_due_tasks()
            with session_scope() as s:
                st = s.get(AgentState, AGENT)
                if st:
                    st.last_heartbeat, st.status = datetime.now(UTC), "running"
            if time.time() - last_dep > 3600:
                last_dep = time.time()
                with session_scope() as s:
                    st = s.get(AgentState, AGENT)
                    det = dict(st.detail or {})
                    for key, cur, etype in (("deps_hash", deps_hash(), "dependency_change"), ("config_hash", config_hash(), "config_change")):
                        if det.get(key) != cur:
                            pipeline.finding(AGENT, etype, "MEDIUM", {"previous": str(det.get(key))[:12], "current": cur[:12]}, verified=True)
                        det[key] = cur
                    st.detail = det
        except Exception as ex:  # noqa: BLE001
            pipeline.finding(AGENT, "agent_error", "HIGH", {"error": str(ex)[:150]})
