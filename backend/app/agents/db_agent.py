"""AGENT 1 - Database Intelligence. Inventory + verified baseline, change tracking (ORM change-data-capture on commit),
and persistent periodic reconciliation (default 30 min) that detects out-of-band changes (raw SQL, direct DB access).
Limits: ORM CDC cannot see writes made outside this app (reconciliation catches state drift, not who did it);
for PostgreSQL enable pgaudit/log_statement for statement-level evidence (see docs/AGENTS.md)."""

import hashlib
import json
import threading
import time
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta

from sqlalchemy import event, func, inspect, select, text
from sqlalchemy.orm import Session

from .. import models
from ..core.config import get_settings
from ..models import AgentState, DbBaseline, DbTableState, Setting, session_scope
from . import context as cx
from . import pipeline

AGENT = "db-agent"
# table -> columns hashed per row (secrets only as hashes). servers: operational fields (status/last_seen) deliberately excluded.
INTEGRITY: dict[str, tuple[type, tuple[str, ...]]] = {
    "users": (models.User, ("id", "username", "password_hash", "role", "active")),
    "servers": (models.Server, ("id", "name", "key_hash", "hostname", "ip")),
    "scheduled_tasks": (models.ScheduledTask, ("id", "handler", "params", "run_at", "created_by", "signature")),
    "scheduled_jobs": (models.ScheduledJob, ("name", "kind", "schedule", "config_hash", "enabled")),
    "settings": (models.Setting, ("key", "value")),
    "model_meta": (models.ModelMeta, ("version", "path", "algorithm")),
}
CDC_EVENT_TABLES = set(INTEGRITY) | {"incidents"}
VOLUME = ("log_events", "ml_predictions", "collector_health", "app_events", "db_change_events", "ghost_outbox", "job_executions")
BULK = {"HIGH": 20, "CRITICAL": 100}
_recent: dict[tuple[str, str], deque] = defaultdict(deque)
_lock = threading.Lock()
_inflight = 0  # sessions with flushed-but-uncommitted tracked writes


def canon(o) -> str:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str)


def row_hash(obj, cols: tuple[str, ...]) -> str:
    return hashlib.sha256(canon([getattr(obj, c) for c in cols]).encode()).hexdigest()[:32]


# ------------------------------------------------------------ inventory
def inventory(engine) -> dict:
    insp, d = inspect(engine), engine.dialect.name
    q = engine.dialect.identifier_preparer.quote
    inv: dict = {"engine": d, "tables": {}, "triggers": [], "privileges": [], "audit_config": {}}
    with engine.connect() as c:
        inv["version"] = c.execute(text("SELECT sqlite_version()" if d == "sqlite" else "SELECT version()")).scalar()
        if d == "sqlite":
            inv["db_size_bytes"] = (c.execute(text("PRAGMA page_count")).scalar() or 0) * (c.execute(text("PRAGMA page_size")).scalar() or 0)
            inv["triggers"] = sorted(f"{r[1]}.{r[0]}" for r in c.execute(text("SELECT name, tbl_name FROM sqlite_master WHERE type='trigger'")))
            inv["audit_config"] = {"supported": False, "note": "SQLite has no native audit log; protective triggers + CDC + Ghost evidence are used"}
            inv["privileges"] = "not supported by SQLite (file-level permissions)"
        else:
            inv["db_size_bytes"] = c.execute(text("SELECT pg_database_size(current_database())")).scalar()
            inv["triggers"] = sorted(
                f"{r[1]}.{r[0]}"
                for r in c.execute(text("SELECT t.tgname, c.relname FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE NOT t.tgisinternal"))
            )
            inv["privileges"] = sorted(
                f"{r[0]}:{r[1]}:{r[2]}"
                for r in c.execute(text("SELECT grantee, table_name, privilege_type FROM information_schema.role_table_grants WHERE table_schema='public'"))
            )
            inv["audit_config"] = {
                "log_statement": c.execute(text("SHOW log_statement")).scalar(),
                "pgaudit": bool(c.execute(text("SELECT 1 FROM pg_extension WHERE extname='pgaudit'")).scalar()),
            }
        for t in sorted(insp.get_table_names()):
            pk = insp.get_pk_constraint(t).get("constrained_columns", [])
            rows = c.execute(text(f"SELECT COUNT(*) FROM {q(t)}")).scalar()  # noqa: S608 - identifier from inspector, quoted  # nosec B608
            size = None
            try:
                size = c.execute(
                    text("SELECT pg_total_relation_size(:t)" if d != "sqlite" else "SELECT SUM(pgsize) FROM dbstat WHERE name=:t"), {"t": t}
                ).scalar()
            except Exception:  # noqa: BLE001 - dbstat not compiled in
                c.rollback()
            inv["tables"][t] = {
                "columns": [{"name": x["name"], "type": str(x["type"]), "nullable": x["nullable"], "pk": x["name"] in pk} for x in insp.get_columns(t)],
                "indexes": sorted(
                    f"{i['name']}({','.join(c2 for c2 in i['column_names'] if c2)}){'U' if i.get('unique') else ''}" for i in insp.get_indexes(t)
                ),
                "foreign_keys": sorted(
                    f"{','.join(f['constrained_columns'])}->{f['referred_table']}({','.join(f['referred_columns'])})" for f in insp.get_foreign_keys(t)
                ),
                "unique": sorted(u["name"] or ",".join(u["column_names"]) for u in insp.get_unique_constraints(t)),
                "checks": sorted(str(x.get("sqltext")) for x in insp.get_check_constraints(t)),
                "row_count": rows,
                "size_bytes": size,
                "avg_row_bytes": round(size / rows) if size and rows else None,
            }
    return inv


def structure_hash(inv: dict) -> str:
    s = {
        "engine": inv["engine"],
        "triggers": inv["triggers"],
        "privileges": inv["privileges"],
        "tables": {t: {k: v for k, v in d.items() if k not in ("row_count", "size_bytes", "avg_row_bytes")} for t, d in inv["tables"].items()},
    }
    return hashlib.sha256(canon(s).encode()).hexdigest()


def diff_structure(old: dict, new: dict) -> list[str]:
    out = []
    ot, nt = old["tables"], new["tables"]
    out += [f"table added: {t}" for t in nt if t not in ot] + [f"table REMOVED: {t}" for t in ot if t not in nt]
    for t in nt.keys() & ot.keys():
        oc, nc = {c["name"]: c for c in ot[t]["columns"]}, {c["name"]: c for c in nt[t]["columns"]}
        out += [f"{t}: column added {c}" for c in nc.keys() - oc.keys()] + [f"{t}: column REMOVED {c}" for c in oc.keys() - nc.keys()]
        out += [f"{t}.{c}: type/nullable changed" for c in nc.keys() & oc.keys() if nc[c] != oc[c]]
        for k in ("indexes", "foreign_keys", "unique", "checks"):
            if ot[t][k] != nt[t][k]:
                out.append(f"{t}: {k} changed")
    out += [f"trigger REMOVED: {x}" for x in set(old["triggers"]) - set(new["triggers"])] + [
        f"trigger added: {x}" for x in set(new["triggers"]) - set(old["triggers"])
    ]
    if old.get("privileges") != new.get("privileges"):
        out.append("database privileges changed")
    return out


# ------------------------------------------------------------ baseline / state
def _snapshot(s: Session, table: str) -> dict:
    model, cols = INTEGRITY[table]
    snap = {}
    for o in s.scalars(select(model)):  # type: ignore[var-annotated]
        pk = str(getattr(o, cols[0]))
        snap[pk] = {"h": row_hash(o, cols)}
        if table == "users":
            snap[pk].update(role=o.role, active=o.active)
    return snap


def get_setting(s: Session, key: str, default: str) -> str:
    r = s.get(Setting, key)
    return r.value if r else default


def interval_minutes() -> int:
    with session_scope() as s:
        return int(get_setting(s, "reconcile_minutes", str(get_settings().reconcile_minutes)))


def initialize() -> None:
    """Run at startup: first-ever deployment creates inventory baseline + integrity state; later starts keep existing (so drift while down is detected)."""
    engine = models.get_engine()
    with session_scope() as s:
        st = s.get(AgentState, AGENT) or AgentState(name=AGENT)
        s.add(st)
        if not s.scalar(select(DbBaseline).limit(1)):
            inv = inventory(engine)
            s.add(
                DbBaseline(
                    engine=inv["engine"], version=str(inv["version"])[:255], structure_hash=structure_hash(inv), inventory=inv, accepted_by="initial-deployment"
                )
            )
            st.last_run = datetime.now(UTC)
            pipeline.finding(
                AGENT,
                "db_baseline_created",
                "INFO",
                {"tables": len(inv["tables"]), "engine": inv["engine"], "structure_hash": structure_hash(inv)},
                verified=True,
            )
        for t in INTEGRITY:
            if not s.get(DbTableState, t):
                s.add(DbTableState(table_name=t, row_count=0, detail=_snapshot(s, t)))
        for t in ("audit_logs", *VOLUME):
            if not s.get(DbTableState, t):
                s.add(
                    DbTableState(
                        table_name=t,
                        row_count=s.execute(text(f"SELECT COUNT(*) FROM {t}")).scalar() or 0,  # noqa: S608  # nosec B608 - identifiers come from the inspector / fixed tuples
                        detail={"min_id": _minid(s, t), "max_id": _maxid(s, t)},
                    )
                )  # noqa: S608 - fixed names
        st.status, st.last_heartbeat = "running", datetime.now(UTC)


def _maxid(s: Session, t: str):
    try:
        return s.execute(text(f"SELECT MAX(id) FROM {t}")).scalar()  # noqa: S608 - fixed names  # nosec B608
    except Exception:  # noqa: BLE001
        return None


def _table_drift(t: str):
    with session_scope() as s2:
        old = dict((s2.get(DbTableState, t).detail if s2.get(DbTableState, t) else {}) or {})
        cur = _snapshot(s2, t)
    added, removed = sorted(cur.keys() - old.keys()), sorted(old.keys() - cur.keys())
    modified = sorted(k for k in cur.keys() & old.keys() if cur[k]["h"] != old[k]["h"])
    return (added, removed, modified, cur, old) if (added or removed or modified) else None


def _confirmed_drift(t: str):
    """Report drift only if it persists after in-flight commits settle and tracked-state updates are applied (avoids false positives)."""
    deadline = time.time() + 3
    while _inflight > 0 and time.time() < deadline:
        time.sleep(0.05)
    drain_state_updates()
    first = _table_drift(t)
    if not first:
        return None
    time.sleep(1.0)
    drain_state_updates()
    return _table_drift(t)


def _minid(s: Session, t: str):
    try:
        return s.execute(text(f"SELECT MIN(id) FROM {t}")).scalar()  # noqa: S608 - fixed names  # nosec B608
    except Exception:  # noqa: BLE001
        return None


# ------------------------------------------------------------ CDC listeners
def _leave(session: Session) -> None:
    global _inflight
    if session.info.pop("cdc_counted", False):
        with _lock:
            _inflight -= 1


def _after_flush(session: Session, _ctx) -> None:
    global _inflight
    if not session.info.get("cdc_counted"):
        session.info["cdc_counted"] = True
        with _lock:
            _inflight += 1
    pend = session.info.setdefault("cdc", [])
    try:
        for kind, objs in (
            ("insert", session.new),
            ("delete", session.deleted),
            ("update", [o for o in session.dirty if session.is_modified(o, include_collections=False)]),
        ):
            for o in objs:
                t = getattr(o, "__tablename__", None)
                if t not in CDC_EVENT_TABLES:
                    continue
                insp = inspect(o)
                pk = ",".join(str(v) for v in insp.mapper.primary_key_from_instance(o))
                changed = [a.key for a in insp.attrs if a.history.has_changes()] if kind == "update" else []
                d = {"table": t, "op": kind, "pk": pk, "changed": changed}
                if t == "servers" and kind == "update" and not set(changed) & {"name", "key_hash", "hostname", "ip", "key_prefix"}:
                    continue  # operational updates (status/last_seen) are not security-relevant
                if t == "users" and kind == "update":
                    for a in ("role", "active"):
                        if a in changed:
                            h = inspect(o).attrs[a].history
                            d[a] = {"old": list(h.deleted)[:1], "new": list(h.added)[:1]}
                if t in INTEGRITY and (
                    kind != "update" or set(changed) & set(INTEGRITY[t][1])
                ):  # operational-only updates must NOT absorb out-of-band rows into tracked state
                    model, cols = INTEGRITY[t]
                    d["_state"] = None if kind == "delete" else {"h": row_hash(o, cols), **({"role": o.role, "active": o.active} if t == "users" else {})}
                pend.append(d)
    except Exception:  # noqa: BLE001 - monitoring must not break writes
        pipeline.stats["last_flush_error"] = "cdc after_flush failed"


def _after_commit(session: Session) -> None:
    try:
        _after_commit_inner(session)
    finally:
        _leave(session)


def _after_commit_inner(session: Session) -> None:
    pend = session.info.pop("cdc", None)
    if not pend:
        return
    now = time.time()
    for d in pend:
        state = d.pop("_state", "n/a")
        t, op, pk = d["table"], d["op"], d["pk"]
        pipeline.db_change(t, op, pk, {k: v for k, v in d.items() if k not in ("table", "op", "pk")})
        if state != "n/a":
            _apply_state(t, pk, state)
        with _lock:
            if op in ("delete", "update"):
                dq = _recent[(t, op)]
                dq.append(now)
                while dq and now - dq[0] > 60:
                    dq.popleft()
                for sev, n in sorted(BULK.items(), key=lambda x: -x[1]):
                    if len(dq) >= n:
                        verified = sev == "CRITICAL" and op == "delete"
                        pipeline.finding(
                            AGENT, "bulk_delete_verified" if verified else f"bulk_{op}", sev, {"table": t, "count_60s": len(dq)}, resource=t, verified=True
                        )
                        dq.clear()
                        break
        if t == "users" and op == "update" and ("role" in d or "active" in d):
            to_admin = d.get("role", {}).get("new") == ["admin"]
            pipeline.finding(
                AGENT,
                "privilege_change",
                "HIGH" if to_admin else "MEDIUM",
                {"user_pk": pk, "role": d.get("role"), "active": d.get("active")},
                resource=f"users:{pk}",
                verified=True,
            )


def _apply_state(table: str, pk: str, state) -> None:
    """Mirror a committed ORM change into the integrity state (so only NON-ORM changes show up as drift)."""

    def run() -> None:
        with session_scope() as s:
            st = s.get(DbTableState, table)
            if st:
                det = dict(st.detail or {})
                det.pop(pk, None) if state is None else det.__setitem__(pk, state)
                st.detail, st.updated_at = det, datetime.now(UTC)

    _pending_state.append(run)  # applied by drain_state_updates() (agent loop / before reconcile) -- never inside the committing request


_pending_state: list = []


def reset() -> None:
    """Clear in-memory tracking (called on every service start)."""
    global _inflight
    _pending_state.clear()
    _recent.clear()
    with _lock:
        _inflight = 0


def drain_state_updates() -> None:
    while _pending_state:
        _pending_state.pop(0)()


def _before_flush(session: Session, _ctx, _inst) -> None:
    from . import control

    if control.state["frozen"] and not session.info.get("allow_frozen"):
        for o in list(session.new) + list(session.dirty) + list(session.deleted):
            if getattr(o, "__tablename__", None) in CDC_EVENT_TABLES:
                raise RuntimeError("Database writes are suspended by security containment")


def _on_rollback(session: Session, _t) -> None:
    session.info.pop("cdc", None)
    _leave(session)


_registered = False


def register_listeners() -> None:
    global _registered
    if not _registered:
        event.listen(Session, "after_flush", _after_flush)
        event.listen(Session, "after_commit", _after_commit)
        event.listen(Session, "before_flush", _before_flush)
        event.listen(Session, "after_soft_rollback", _on_rollback)
        _registered = True


# ------------------------------------------------------------ reconciliation
def reconcile(trigger: str = "scheduled") -> dict:
    """Compare live DB with baseline + tracked state. Cheap: structure reflection, small-table row hashes, COUNTs (no full scans of volume tables)."""
    from . import backend_agent

    findings: list[str] = []
    with backend_agent.job_run("db-reconcile") as run:
        drain_state_updates()
        mins = interval_minutes()
        engine = models.get_engine()
        inv = inventory(engine)
        h = structure_hash(inv)
        with session_scope() as s:
            base = s.scalars(select(DbBaseline).order_by(DbBaseline.id.desc())).first()
            st = s.get(AgentState, AGENT) or AgentState(name=AGENT)
            s.add(st)
            det = dict(st.detail or {})
            if base and base.structure_hash != h and det.get("alerted_hash") != h:
                diff = diff_structure(base.inventory, inv)
                crit = any("trigger REMOVED" in x or "audit" in x.lower() for x in diff)
                pipeline.finding(
                    AGENT,
                    "schema_change",
                    "CRITICAL" if crit else "HIGH",
                    {"changes": diff[:30], "baseline_hash": base.structure_hash, "current_hash": h},
                    verified=True,
                    message="Database structure differs from the verified baseline (accept the new baseline once reviewed)",
                )
                det["alerted_hash"] = h
                findings.append("schema_change")
            for t in INTEGRITY:  # row-level integrity of security-critical tables
                dr = _confirmed_drift(t)
                if dr:
                    added, removed, modified, cur, old = dr
                    esc = [
                        k for k in modified if t == "users" and (cur[k].get("role") != old[k].get("role") or cur[k].get("active") != old[k].get("active"))
                    ] or [k for k in added if t == "users"]
                    etype = (
                        "privilege_escalation_out_of_band"
                        if esc
                        else ("forged_scheduled_task" if t == "scheduled_tasks" and (added or modified) else "out_of_band_modification")
                    )
                    sev = "CRITICAL" if etype != "out_of_band_modification" or t in ("users", "servers") else "HIGH"
                    pipeline.finding(
                        AGENT,
                        etype,
                        sev,
                        {
                            "table": t,
                            "added": added[:20],
                            "removed": removed[:20],
                            "modified": modified[:20],
                            "note": "change not made through the application (no ORM trace); confirmed on re-check",
                        },
                        resource=t,
                        verified=True,
                    )
                    pipeline.db_change(
                        t,
                        "drift",
                        ",".join((added + removed + modified)[:5]),
                        {"added": len(added), "removed": len(removed), "modified": len(modified)},
                        source="reconcile",
                        verification="drift",
                    )
                    findings.append(etype)
                    stt = s.get(DbTableState, t)
                    if stt:
                        stt.detail, stt.updated_at = cur, datetime.now(UTC)
            alog = s.get(DbTableState, "audit_logs")
            n, mn, mx = (
                s.execute(text("SELECT COUNT(*) FROM audit_logs")).scalar() or 0,
                _minid(s, "audit_logs"),
                s.execute(text("SELECT MAX(id) FROM audit_logs")).scalar(),
            )
            prev = (alog.detail or {}) if alog else {}
            gaps = engine.dialect.name == "sqlite" and mn is not None and n != (mx - mn + 1)
            if alog and (
                n < alog.row_count or (prev.get("max_id") or 0) > (mx or 0) or (prev.get("min_id") is not None and (mn or 0) > prev["min_id"]) or gaps
            ):
                pipeline.finding(
                    AGENT,
                    "audit_tamper",
                    "CRITICAL",
                    {
                        "previous_count": alog.row_count,
                        "current_count": n,
                        "id_gaps": bool(gaps),
                        "note": "audit records that existed at the last reconciliation are missing",
                    },
                    resource="audit_logs",
                    verified=True,
                )
                findings.append("audit_tamper")
            if alog:
                alog.row_count, alog.detail, alog.updated_at = n, {"min_id": mn, "max_id": mx}, datetime.now(UTC)
            since = datetime.now(UTC) - timedelta(minutes=mins * 2)
            retained = bool(
                s.scalar(
                    select(func.count())
                    .select_from(models.JobExecution)
                    .where(models.JobExecution.job_name == "retention", models.JobExecution.started >= since)
                )
            )
            for t in VOLUME:
                vs = s.get(DbTableState, t)
                n = inv["tables"].get(t, {}).get("row_count", 0)
                if vs:
                    prev = vs.row_count
                    if n > max(50_000, prev * 5) + prev:
                        pipeline.finding(AGENT, "unusual_data_growth", "MEDIUM", {"table": t, "previous": prev, "current": n}, resource=t)
                        findings.append("unusual_data_growth")
                    elif prev > 1000 and n < prev * 0.8 and not retained and t != "ghost_outbox":
                        pipeline.finding(
                            AGENT,
                            "unexpected_deletion",
                            "HIGH",
                            {"table": t, "previous": prev, "current": n, "note": "no retention run recorded"},
                            resource=t,
                            verified=True,
                        )
                        findings.append("unexpected_deletion")
                    vs.row_count, vs.updated_at = n, datetime.now(UTC)
            st.last_run, st.last_heartbeat, st.status, st.detail = datetime.now(UTC), datetime.now(UTC), "running", det
        pipeline.finding(
            AGENT,
            "db_reconcile_completed",
            "INFO",
            {"trigger": trigger, "findings": findings, "tables": len(inv["tables"]), "structure_hash": h},
            verified=True,
        )
        run["result"] = {"findings": findings, "structure_hash": h}
    return {"findings": findings, "structure_hash": h}


def accept_baseline(by: str) -> dict:
    inv = inventory(models.get_engine())
    with session_scope() as s:
        s.add(DbBaseline(engine=inv["engine"], version=str(inv["version"])[:255], structure_hash=structure_hash(inv), inventory=inv, accepted_by=by[:64]))
        st = s.get(AgentState, AGENT)
        if st:
            st.detail = {**(st.detail or {}), "alerted_hash": None}
    pipeline.finding(AGENT, "baseline_accepted", "MEDIUM", {"accepted_by": by, "structure_hash": structure_hash(inv)}, verified=True)
    return {"structure_hash": structure_hash(inv)}


def is_due() -> bool:
    """Persistent due-check from stored last_run + persisted interval (survives restarts)."""
    with session_scope() as s:
        st = s.get(AgentState, AGENT)
        mins = int(get_setting(s, "reconcile_minutes", str(get_settings().reconcile_minutes)))
        return not st or not st.last_run or datetime.now(UTC) - st.last_run >= timedelta(minutes=mins)


def loop(stop: threading.Event) -> None:
    """Persistent scheduler: due-ness is computed from the stored last_run, so restarts neither skip nor duplicate runs."""
    while not stop.wait(5):
        pipeline.beats[AGENT] = time.time()
        try:
            drain_state_updates()
            due = is_due()
            with session_scope() as s:
                st = s.get(AgentState, AGENT)
                if st:
                    st.last_heartbeat, st.status = datetime.now(UTC), "running"
            if due:
                reconcile()
        except Exception as ex:  # noqa: BLE001
            pipeline.finding(AGENT, "agent_error", "HIGH", {"error": str(ex)[:150]})
            cx.request_id.set(None)
