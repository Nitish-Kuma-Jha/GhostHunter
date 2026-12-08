"""App <-> Ghost Event Informer over real HTTP (Ghost runs as its own uvicorn server with its own DB and secrets)."""

import json
import os
import threading
import time

import pytest

uvicorn = pytest.importorskip("uvicorn")
ghost_server = pytest.importorskip("ghost_informer.server")
from fastapi.testclient import TestClient  # noqa: E402

from app.agents import control, pipeline  # noqa: E402
from app.core.config import get_settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import GhostOutbox, session_scope  # noqa: E402

SRC = {s: (s[:3] * 16)[:32] for s in ("app", "db-agent", "backend-agent", "unified-agent")}
AD = {"Authorization": "Bearer " + "a" * 32}


class Srv(uvicorn.Server):
    def install_signal_handlers(self):
        pass


def start_ghost(tmp_path, port=0, **kw):
    cfg = {
        "env": "test",
        "db": str(tmp_path / "ghost.db"),
        "sources": SRC,
        "checkpoint_key": "k" * 32,
        "admin_token": "a" * 32,
        "status_token": "t" * 32,
        "webhooks": [],
        "escalation": [],
        "emails": [],
        "alert_secret": "x" * 32,
        "smtp_host": "",
        "smtp_port": 25,
        "smtp_user": "",
        "smtp_pass": "",
        "smtp_from": "g@l",
        "outbox_file": str(tmp_path / "out.jsonl"),
        "min_alert": "HIGH",
        "heartbeat_timeout": 3600,
        "watch_interval": 1,
        "checkpoint_interval": 3600,
        "verify_interval": 3600,
        "control_url": "",
        "control_secret": "",
        "auto_contain": False,
        "retry_base": 0.1,
        "heartbeat_file": str(tmp_path / "hb"),
        **kw,
    }
    server = Srv(uvicorn.Config(ghost_server.create_app(cfg), host="127.0.0.1", port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    return server, t, server.servers[0].sockets[0].getsockname()[1]


def stop(server, t):
    server.should_exit = True
    t.join(5)


def ghost_get(port, path):
    import urllib.request

    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers=AD)
    with urllib.request.urlopen(req, timeout=5) as r:  # noqa: S310
        return json.loads(r.read())


def test_events_reach_independent_ghost_survive_outage_and_stay_verifiable(tmp_path):
    g, gt, port = start_ghost(tmp_path)
    os.environ.update(
        SENTINELX_DATABASE_URL=f"sqlite:///{tmp_path}/app.db",
        SENTINELX_GHOST_URL=f"http://127.0.0.1:{port}",
        SENTINELX_GHOST_SECRETS=json.dumps(SRC),
        SENTINELX_GHOST_STATUS_TOKEN="t" * 32,
        SENTINELX_CONTROL_STATE=str(tmp_path / "c.json"),
    )
    get_settings.cache_clear()
    control.reset_for_tests()
    try:
        with TestClient(create_app()) as c:
            tok = c.post("/api/v1/auth/login", data={"username": "admin", "password": "Adm1n-Test-Pass!"}).json()["access_token"]
            H = {"Authorization": f"Bearer {tok}"}
            c.post("/api/v1/users", json={"username": "carol", "password": "Carol-Pass-12345", "role": "analyst"}, headers=H)
            for _ in range(7):
                c.post("/api/v1/auth/login", data={"username": "carol", "password": "bad"})
            pipeline.flush()
            assert pipeline.send_pending() > 0
            for src in SRC:
                pipeline._post("/v1/heartbeat", src, {})
            evs = ghost_get(port, "/v1/events?limit=500")
            types = {(e["source"], e["etype"]) for e in evs}
            assert (
                ("db-agent", "db_baseline_created") in types
                and ("db-agent", "db_insert") in types
                and ("backend-agent", "service_start") in types
                and ("app", "auth_failure") in types
            )
            assert "Carol-Pass" not in json.dumps(evs) and "password_hash" not in json.dumps(evs)
            assert ghost_get(port, "/v1/verify")["ok"] is True
            o = c.get("/api/v1/security/overview", headers=H).json()
            assert o["components"]["ghost"]["status"] == "healthy" and o["components"]["ghost"]["last_verify"] in (True, None)
            # --- Ghost goes down: app keeps working, events buffer durably, status is UNAVAILABLE (never healthy)
            stop(g, gt)
            c.post("/api/v1/users", json={"username": "dave", "password": "Dave-Pass-123456", "role": "viewer"}, headers=H)
            pipeline.flush()
            assert pipeline.send_pending() == 0
            with session_scope() as s:
                assert s.query(GhostOutbox).filter_by(state="pending").count() >= 1
            o = c.get("/api/v1/security/overview", headers=H).json()
            assert o["components"]["ghost"]["status"] == "unavailable" and o["overall"]["status"] == "unavailable"
            assert c.get("/api/v1/overview", headers=H).status_code == 200  # app unaffected
            # --- Ghost returns (same DB): buffered events delivered, idempotent, chain still verifies, no sequence gaps
            g, gt, _ = start_ghost(tmp_path, port=port)
            assert pipeline.send_pending() >= 1
            assert pipeline.send_pending() == 0
            evs = ghost_get(port, "/v1/events?limit=500")
            assert any(e["etype"] == "db_insert" and e["resource"].startswith("users:") for e in evs[:20])
            assert not [e for e in evs if e["etype"] in ("sequence_gap", "sequence_regression")]
            assert ghost_get(port, "/v1/verify")["ok"] is True
            # --- local evidence tampering cannot rewrite what Ghost already holds
            n_before = len(ghost_get(port, "/v1/events?limit=500"))
            from sqlalchemy import text

            with session_scope() as s:
                s.execute(text("DELETE FROM app_events"))
                s.execute(text("DELETE FROM ghost_outbox"))
            assert len(ghost_get(port, "/v1/events?limit=500")) >= n_before
    finally:
        stop(g, gt)
        for k in ("SENTINELX_GHOST_URL", "SENTINELX_GHOST_SECRETS", "SENTINELX_GHOST_STATUS_TOKEN"):
            os.environ.pop(k, None)
        get_settings.cache_clear()


def test_deleting_outbox_creates_a_detectable_sequence_gap(tmp_path):
    g, gt, port = start_ghost(tmp_path)
    os.environ.update(
        SENTINELX_DATABASE_URL=f"sqlite:///{tmp_path}/app.db",
        SENTINELX_GHOST_URL=f"http://127.0.0.1:{port}",
        SENTINELX_GHOST_SECRETS=json.dumps(SRC),
        SENTINELX_GHOST_STATUS_TOKEN="t" * 32,
        SENTINELX_CONTROL_STATE=str(tmp_path / "c.json"),
    )
    get_settings.cache_clear()
    control.reset_for_tests()
    try:
        with TestClient(create_app()):
            pipeline.flush()
            pipeline.send_pending()
            pipeline.finding("db-agent", "evidence_1", "LOW", {})
            pipeline.finding("db-agent", "evidence_2", "LOW", {})
            pipeline.finding("db-agent", "evidence_3", "LOW", {})
            pipeline.flush()
            with session_scope() as s:  # attacker removes un-sent evidence from the local outbox
                s.query(GhostOutbox).filter(GhostOutbox.payload["etype"].as_string() == "evidence_2").delete(synchronize_session=False)
            pipeline.send_pending()
            types = [e["etype"] for e in ghost_get(port, "/v1/events?limit=500")]
            assert "sequence_gap" in types and "evidence_3" in types and "evidence_2" not in types
    finally:
        stop(g, gt)
        for k in ("SENTINELX_GHOST_URL", "SENTINELX_GHOST_SECRETS", "SENTINELX_GHOST_STATUS_TOKEN"):
            os.environ.pop(k, None)
        get_settings.cache_clear()
