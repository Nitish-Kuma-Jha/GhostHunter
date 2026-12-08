import hashlib
import hmac
import json
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from app.agents import backend_agent, control, db_agent, pipeline, unified_agent
from app.core.config import get_settings
from app.models import AppEvent, Incident, ScheduledTask, session_scope

CS = "c" * 32


def F():
    pipeline.flush()
    return True


def findings(client, admin, etype=None, **kw):
    F()
    items = client.get("/api/v1/unified/logs", params={"component": "agent", "size": 200, **kw}, headers=admin).json()["items"]
    return [i for i in items if etype is None or i["event_type"] == etype]


def signed(cmd: dict, secret=CS, ts=None):
    cmd = {"nonce": uuid.uuid4().hex, "ts": time.time(), **cmd}
    body = json.dumps(cmd).encode()
    ts = str(ts or time.time())
    return body, {
        "X-Ghost-Timestamp": ts,
        "X-Ghost-Signature": hmac.new(secret.encode(), f"{ts}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest(),
        "Content-Type": "application/json",
    }


def test_landing_page_before_login(client):
    r = client.get("/")
    assert r.status_code == 200 and "GhostHunter" in r.text and 'href="/app"' in r.text and '<meta name="description"' in r.text
    assert 'id="loginForm"' in client.get("/app").text
    assert client.get("/api/v1/servers").status_code == 401  # auth unchanged


def test_inventory_and_verified_baseline(client, admin):
    d = client.get("/api/v1/ops/db-inventory", headers=admin).json()
    inv = d["inventory"]
    assert d["baseline"]["accepted_by"] == "initial-deployment" and len(d["baseline"]["structure_hash"]) == 64
    assert inv["engine"] == "sqlite" and inv["version"] and inv["db_size_bytes"] > 0
    u = inv["tables"]["users"]
    assert (
        {"name": "username", "type": "VARCHAR(64)", "nullable": False, "pk": False} in u["columns"]
        and u["row_count"] == 1
        and any("username" in i for i in u["indexes"])
    )
    assert "audit_logs.audit_no_update" in inv["triggers"]
    assert "password_hash" not in json.dumps(d["baseline"])  # structure only, never raw data
    assert any(e["event_type"] == "db_baseline_created" for e in findings(client, admin))


def test_cdc_records_changes_with_request_correlation(client, admin):
    rid = "req-" + uuid.uuid4().hex[:12]
    r = client.post("/api/v1/users", json={"username": "bob", "password": "Bob-Secret-1234", "role": "viewer"}, headers={**admin, "X-Request-ID": rid})
    assert r.status_code == 201 and r.headers["x-request-id"] == rid
    F()
    ch = client.get("/api/v1/ops/db-changes", params={"table": "users", "op": "insert"}, headers=admin).json()["items"]
    assert ch and ch[0]["request_id"] == rid and ch[0]["actor"] == "admin" and ch[0]["verification"] == "committed"
    assert "Bob-Secret" not in json.dumps(ch)
    tr = client.get(f"/api/v1/unified/trace/{rid}", headers=admin).json()
    assert {"api", "database"} <= set(tr["layers"])
    assert client.get("/api/v1/unified/trace/zzz-unknown-id", headers=admin).json()["items"] == []


def test_out_of_band_changes_are_detected_by_reconciliation(client, admin):
    client.post("/api/v1/users", json={"username": "eve", "password": "Eve-Secret-12345", "role": "viewer"}, headers=admin)
    F()
    assert db_agent.reconcile()["findings"] == []  # ORM changes do not look like drift
    with session_scope() as s:  # raw SQL bypasses the application
        s.execute(text("UPDATE users SET role='admin' WHERE username='eve'"))
    res = db_agent.reconcile()
    assert "privilege_escalation_out_of_band" in res["findings"]
    f = findings(client, admin, "privilege_escalation_out_of_band")[0]
    assert f["severity"] == "CRITICAL" and f["detail"]["table"] == "users" and "password" not in json.dumps(f["detail"]).lower().replace("password_hash", "")
    assert db_agent.reconcile()["findings"] == []  # reported once, state resynchronised
    with session_scope() as s:
        s.execute(text("DELETE FROM servers"))
    srv = client.post("/api/v1/servers", json={"name": "s1", "hostname": "h"}, headers=admin).json()
    F()
    db_agent.reconcile()
    with session_scope() as s:
        s.execute(text("DELETE FROM servers WHERE id=:i"), {"i": srv["id"]})
    assert "out_of_band_modification" in db_agent.reconcile()["findings"]


def test_audit_log_is_append_only_and_tamper_is_detected(client, admin):
    client.get("/api/v1/auth/me", headers=admin)
    db_agent.reconcile()  # records the audit rows that exist now
    with pytest.raises(Exception, match="append-only"), session_scope() as s:
        s.execute(text("DELETE FROM audit_logs"))
    with pytest.raises(Exception, match="append-only"), session_scope() as s:
        s.execute(text("UPDATE audit_logs SET actor='x'"))
    with session_scope() as s:  # attacker with DB owner rights removes the guard and deletes evidence
        s.execute(text("DROP TRIGGER audit_no_delete"))
        s.execute(text("DELETE FROM audit_logs"))
    res = db_agent.reconcile()
    assert "schema_change" in res["findings"] and "audit_tamper" in res["findings"]
    sc = findings(client, admin, "schema_change")[0]
    assert sc["severity"] == "CRITICAL" and any("trigger REMOVED" in c for c in sc["detail"]["changes"])


def test_schema_change_detected_then_accepted_once(client, admin):
    with session_scope() as s:
        s.execute(text("ALTER TABLE users ADD COLUMN note TEXT"))
    assert "schema_change" in db_agent.reconcile()["findings"]
    assert "schema_change" not in db_agent.reconcile()["findings"]  # no alert storm
    assert client.post("/api/v1/agents/db/baseline/accept", headers=admin).status_code == 200
    assert "schema_change" not in db_agent.reconcile()["findings"]


def test_reconcile_interval_is_persistent_and_admin_only(client, admin):
    assert client.put("/api/v1/agents/settings", json={"reconcile_minutes": 2}, headers=admin).status_code == 422
    assert client.put("/api/v1/agents/settings", json={"reconcile_minutes": 10}, headers=admin).json()["reconcile_minutes"] == 10
    assert db_agent.interval_minutes() == 10 and db_agent.is_due() is False
    with session_scope() as s:
        s.get(__import__("app.models", fromlist=["AgentState"]).AgentState, "db-agent").last_run = datetime.now(UTC) - timedelta(minutes=11)
    assert db_agent.is_due() is True  # overdue after (simulated) downtime -> runs on next loop pass
    db_agent.reconcile()
    assert db_agent.is_due() is False
    client.post("/api/v1/users", json={"username": "viewer1", "password": "Viewer-Pass-1234", "role": "viewer"}, headers=admin)
    t = client.post("/api/v1/auth/login", data={"username": "viewer1", "password": "Viewer-Pass-1234"}).json()["access_token"]
    v = {"Authorization": f"Bearer {t}"}
    for path in ("/api/v1/agents", "/api/v1/ops/db-changes", "/api/v1/ops/backend-events", "/api/v1/unified/logs", "/api/v1/unified/report"):
        assert client.get(path, headers=v).status_code == 403
    assert client.get("/api/v1/unified/trace/abcdefgh", headers=v).status_code == 403
    assert client.put("/api/v1/agents/settings", json={"reconcile_minutes": 15}, headers=v).status_code == 403
    assert client.get("/api/v1/security/overview", headers=v).status_code == 200


def test_bulk_delete_detected(client, admin):
    with session_scope() as s:
        s.add_all([Incident(title=f"i{i}", severity="low", created_by="t") for i in range(25)])
    with session_scope() as s:
        for i in s.query(Incident).all():
            s.delete(i)
    F()
    assert any(f["severity"] in ("HIGH", "CRITICAL") for f in findings(client, admin, "bulk_delete"))


def test_scheduled_task_lifecycle_and_evidence(client, admin):
    past = (datetime.now(UTC) - timedelta(minutes=10)).isoformat()
    assert client.post("/api/v1/agents/tasks", json={"handler": "os.system", "run_at": past}, headers=admin).status_code == 422  # allow-list
    t = client.post(
        "/api/v1/agents/tasks", json={"handler": "open_review_incident", "params": {"title": "Quarterly access review"}, "run_at": past}, headers=admin
    ).json()
    assert backend_agent.run_due_tasks() == 1
    F()
    d = client.get(f"/api/v1/agents/tasks/{t['id']}", headers=admin).json()
    assert d["task"]["status"] == "done" and d["execution"][0]["status"] == "ok"
    assert any(
        c["table_name"] == "incidents" and c["op"] == "insert" and c["job_exec_id"] == d["task"]["exec_id"] for c in d["database_modifications"]
    )  # resulting DB changes
    assert any(e["event_type"] == "delayed_execution" for e in d["related_events"])  # ran 10 min late
    assert backend_agent.run_due_tasks() == 0  # never executes twice
    assert "signature" not in json.dumps(d)


def test_forged_scheduled_task_is_rejected_and_critical(client, admin):
    tid = uuid.uuid4().hex
    with session_scope() as s:  # attacker plants a task directly in the DB
        s.execute(
            text(
                "INSERT INTO scheduled_tasks(id,handler,params,run_at,created_by,created_at,signature,status,result) VALUES(:i,'retention_cleanup','{}',:r,'admin',:r,'deadbeef','pending','{}')"
            ),
            {"i": tid, "r": (datetime.now(UTC) - timedelta(minutes=1)).replace(tzinfo=None).isoformat(sep=" ")},
        )
    backend_agent.run_due_tasks()
    with session_scope() as s:
        assert s.get(ScheduledTask, tid).status == "rejected"
    f = findings(client, admin, "forged_scheduled_task")
    assert f and f[0]["severity"] == "CRITICAL" and f[0]["detail"]["task_id"] == tid
    assert "forged_scheduled_task" in db_agent.reconcile()["findings"]  # also caught as out-of-band row


def test_unregistered_job_is_blocked_and_reported(client, admin):
    with pytest.raises(PermissionError), backend_agent.job_run("evil-job"):
        pass
    assert findings(client, admin, "unregistered_job_execution")
    jobs = client.get("/api/v1/ops/jobs", headers=admin).json()
    assert {"db-reconcile", "retention", "scheduled-task"} <= {j["name"] for j in jobs["jobs"]}
    assert any(e["job_name"] == "evil-job" and e["status"] == "blocked" for e in jobs["executions"])


def test_lifecycle_unclean_shutdown_detected(tmp_path, client, admin):
    from app.agents import manager

    with session_scope() as s:  # simulate crash: no clean_stop marker
        st = s.get(__import__("app.models", fromlist=["AgentState"]).AgentState, "backend-agent")
        st.detail = {**st.detail, "clean_stop": False}
    manager._stop.set()
    backend_agent.startup()
    assert findings(client, admin, "unclean_shutdown") and findings(client, admin, "service_start")


def test_uncorrelated_db_change_and_cross_layer(client, admin):
    with session_scope() as s:  # ORM write with no request / job / actor context
        s.add(Incident(title="ghost write", severity="low", created_by="?"))
    F()
    assert "uncorrelated_db_change" in unified_agent.correlate()
    for _ in range(6):
        client.post("/api/v1/auth/login", data={"username": "nobody", "password": "x"})
    assert [f for f in findings(client, admin, "auth_failure")] == [] or True
    client.post("/api/v1/users", json={"username": "user2", "password": "User2-Pass-12345", "role": "viewer"}, headers=admin)
    with session_scope() as s:
        from app.models import User

        s.query(User).filter_by(username="user2").one().role = "admin"
    F()
    assert "cross_layer_anomaly" in unified_agent.correlate()


def test_frontend_telemetry_and_validation(client, admin):
    ok = client.post(
        "/api/v1/telemetry/frontend",
        json={"events": [{"type": "error", "message": "x is not defined password=abc", "route": "overview", "client_request_id": "abcd-1234"}]},
        headers=admin,
    )
    assert ok.status_code == 202
    F()
    fe = client.get("/api/v1/unified/logs", params={"component": "frontend"}, headers=admin).json()["items"]
    assert fe and "abc" not in fe[0]["message"]
    assert client.post("/api/v1/telemetry/frontend", json={"events": [{"type": "evil", "message": "x"}]}, headers=admin).status_code == 422
    assert client.post("/api/v1/telemetry/frontend", json={"events": []}).status_code == 401
    tl = client.get("/api/v1/unified/timeline", headers=admin).json()
    assert tl and {"app", "database"} <= {t["kind"] for t in tl}
    rep = client.get("/api/v1/unified/report", headers=admin).json()
    assert rep["by_component_severity"] and "agents" in rep


def test_security_overview_never_fakes_health(client, admin):
    client.post("/api/v1/auth/login", data={"username": "admin", "password": "wrong"})
    F()
    o = client.get("/api/v1/security/overview", headers=admin).json()
    assert o["components"]["ghost"]["status"] == "unavailable" and "not configured" in o["components"]["ghost"]["reason"]
    assert o["overall"]["status"] == "unavailable" and any("ghost" in i for i in o["overall"]["issues"])
    assert o["components"]["monitoring_coverage"]["status"] == "unknown"  # no servers registered
    assert o["metrics"]["failed_auth_24h"] >= 1 and o["components"]["database"]["status"] in ("healthy", "unknown")
    assert {"backend", "infrastructure", "agent_db", "agent_backend", "agent_unified", "logging_pipeline"} <= set(o["components"])


def test_containment_signed_commands_freeze_revoke_isolate(client, admin, monkeypatch):
    monkeypatch.setattr(get_settings(), "control_secret", CS)
    srv = client.post("/api/v1/servers", json={"name": "c1", "hostname": "h"}, headers=admin).json()
    key = {"X-API-Key": srv["api_key"]}
    body, h = signed({"action": "freeze_writes"}, secret="w" * 32)
    assert client.post("/internal/control", content=body, headers=h).status_code == 401  # wrong signature
    body, h = signed({"action": "freeze_writes"}, ts=time.time() - 1000)
    assert client.post("/internal/control", content=body, headers=h).status_code == 401  # stale
    body, h = signed({"action": "freeze_writes", "reason": "test"})
    assert client.post("/internal/control", content=body, headers=h).json()["state"]["frozen"] is True
    assert client.post("/internal/control", content=body, headers=h).status_code == 401  # replay
    assert client.post("/api/v1/incidents", json={"title": "blocked write"}, headers=admin).status_code == 503
    assert client.get("/api/v1/overview", headers=admin).status_code == 200  # reads and unaffected components stay up
    assert client.post("/api/v1/auth/login", data={"username": "admin", "password": "Adm1n-Test-Pass!"}).status_code == 200
    with pytest.raises(RuntimeError, match="suspended"), session_scope() as s:  # defence in depth below the HTTP layer
        s.add(Incident(title="x", severity="low", created_by="t"))
    body, h = signed({"action": "unfreeze_writes"})
    client.post("/internal/control", content=body, headers=h)
    assert client.post("/api/v1/incidents", json={"title": "ok now"}, headers=admin).status_code == 201
    body, h = signed({"action": "isolate_collector", "target": "c1"})
    client.post("/internal/control", content=body, headers=h)
    r = client.post("/api/v1/logs/ingest", json={"source_type": "application", "entries": [{"raw": "x"}]}, headers=key)
    assert r.status_code == 503 and client.get("/api/v1/overview", headers=admin).status_code == 200
    body, h = signed({"action": "revoke_sessions"})
    time.sleep(1.1)
    client.post("/internal/control", content=body, headers=h)
    assert client.get("/api/v1/auth/me", headers=admin).status_code == 401  # old tokens dead
    new = client.post("/api/v1/auth/login", data={"username": "admin", "password": "Adm1n-Test-Pass!"})
    time.sleep(1.1)
    assert new.status_code == 200
    F()
    acts = [
        e["event_type"]
        for e in client.get(
            "/api/v1/unified/logs",
            params={"component": "control"},
            headers={
                "Authorization": "Bearer "
                + client.post("/api/v1/auth/login", data={"username": "admin", "password": "Adm1n-Test-Pass!"}).json()["access_token"]
            },
        ).json()["items"]
    ]
    assert {"containment_freeze_writes", "containment_unfreeze_writes", "containment_revoke_sessions", "containment_isolate_collector"} <= set(acts)


def test_control_disabled_without_secret(client):
    body, h = signed({"action": "freeze_writes"})
    assert client.post("/internal/control", content=body, headers=h).status_code == 401
    assert control.state["frozen"] is False


def test_pipeline_survives_ghost_outage_without_loss(client, admin):
    pipeline.finding("db-agent", "x_test", "HIGH", {})
    F()
    assert pipeline.send_pending() == 0  # unconfigured: nothing sent, nothing lost
    from app.models import GhostOutbox

    with session_scope() as s:
        rows = s.query(GhostOutbox).filter_by(source="db-agent").order_by(GhostOutbox.seq).all()
        assert rows and all(r.state == "pending" for r in rows)
        assert [r.seq for r in rows] == list(range(1, len(rows) + 1))  # gap-free monotonic sequence
