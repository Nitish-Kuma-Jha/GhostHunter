import hashlib
import hmac
import http.server
import json
import sqlite3
import threading
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from ghost_informer.server import create_app

SRC = {"app": "s" * 32, "db-agent": "d" * 32}
H = {"Authorization": "Bearer " + "a" * 32}


def mk(tmp_path, **kw):
    cfg = {
        "env": "test",
        "db": str(tmp_path / "g.db"),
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
        "heartbeat_timeout": 0.5,
        "watch_interval": 0.2,
        "checkpoint_interval": 3600,
        "verify_interval": 3600,
        "control_url": "",
        "control_secret": "",
        "auto_contain": False,
        "retry_base": 0.01,
        "heartbeat_file": str(tmp_path / "hb"),
        **kw,
    }
    return create_app(cfg)


def sign(src, body: bytes, ts=None, secret=None):
    ts = str(ts or time.time())
    return {
        "X-Ghost-Source": src,
        "X-Ghost-Timestamp": ts,
        "X-Ghost-Signature": hmac.new((secret or SRC[src]).encode(), f"{ts}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest(),
    }


def post(c, path, src, obj, **kw):
    b = json.dumps(obj).encode()
    return c.post(path, content=b, headers={**sign(src, b, **kw), "Content-Type": "application/json"})


def ev(seq, sev="INFO", etype="test", **kw):
    return {"event_id": uuid.uuid4().hex, "src_seq": seq, "etype": etype, "severity": sev, "ts": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime()), **kw}


def test_auth_required(tmp_path):
    with TestClient(mk(tmp_path)) as c:
        assert c.post("/v1/ingest", json={"events": []}).status_code == 401
        assert post(c, "/v1/ingest", "app", {"events": []}, secret="w" * 32).status_code == 401  # wrong secret
        b = json.dumps({"events": []}).encode()
        old = sign("app", b, ts=time.time() - 1000)
        assert c.post("/v1/ingest", content=b, headers=old).status_code == 401  # replay window
        assert c.get("/v1/events").status_code == 401
        assert c.get("/v1/events", headers={"Authorization": "Bearer " + "t" * 32}).status_code == 401  # status token is not admin
        assert c.get("/v1/status", headers={"Authorization": "Bearer " + "t" * 32}).status_code == 200
        assert post(c, "/v1/ingest", "app", {"events": [ev(1)]}).json()["accepted"] == 1


def test_chain_idempotency_and_tamper_detection(tmp_path):
    app = mk(tmp_path)
    with TestClient(app) as c:
        e = [ev(i + 1, payload={"password": "hunter2", "who": "bob@x.com"}) for i in range(5)]
        assert post(c, "/v1/ingest", "app", {"events": e}).json()["accepted"] == 5
        assert post(c, "/v1/ingest", "app", {"events": e}).json()["duplicates"] == 5
        rows = c.get("/v1/events?source=app", headers=H).json()
        assert "hunter2" not in json.dumps(rows) and "bob@x.com" not in json.dumps(rows)
        assert c.post("/v1/checkpoint", headers=H).json()["up_to_seq"] >= 5
        assert c.get("/v1/verify", headers=H).json()["ok"] is True
        db = sqlite3.connect(str(tmp_path / "g.db"))
        with pytest.raises(sqlite3.DatabaseError):
            db.execute("UPDATE events SET severity='INFO' WHERE seq=2")  # trigger blocks ordinary tampering
        with pytest.raises(sqlite3.DatabaseError):
            db.execute("DELETE FROM events WHERE seq=2")
        # attacker with DB-file access drops the trigger and rewrites history
        db.execute("DROP TRIGGER events_no_update")
        db.execute("UPDATE events SET etype='harmless' WHERE seq=3")
        db.commit()
        v = c.get("/v1/verify", headers=H).json()
        assert v["ok"] is False and any("altered at seq 3" in p for p in v["problems"])


def test_deleted_events_and_forged_checkpoint_detected(tmp_path):
    with TestClient(mk(tmp_path)) as c:
        post(c, "/v1/ingest", "app", {"events": [ev(i + 1) for i in range(6)]})
        c.post("/v1/checkpoint", headers=H)
        db = sqlite3.connect(str(tmp_path / "g.db"))
        db.execute("DROP TRIGGER events_no_delete")
        db.execute("DELETE FROM events WHERE seq=3")
        db.commit()
        v = c.get("/v1/verify", headers=H).json()
        assert not v["ok"] and any("missing events" in p or "chain break" in p for p in v["problems"])
        db.execute("DROP TRIGGER cp_no_update")
        db.execute("UPDATE checkpoints SET head_hash='f'*64")
        db.commit()
        assert any("signature invalid" in p for p in c.get("/v1/verify", headers=H).json()["problems"])


def test_sequence_gap_and_regression(tmp_path):
    with TestClient(mk(tmp_path)) as c:
        post(c, "/v1/ingest", "app", {"events": [ev(1), ev(2), ev(5)]})
        post(c, "/v1/ingest", "app", {"events": [ev(2)]})
        types = [e["etype"] for e in c.get("/v1/events", headers=H).json()]
        assert "sequence_gap" in types and "sequence_regression" in types


def test_silent_source_becomes_security_event_and_recovers(tmp_path):
    with TestClient(mk(tmp_path)) as c:
        post(c, "/v1/heartbeat", "app", {})
        time.sleep(1.6)
        evs = c.get("/v1/events?limit=100", headers=H).json()
        silent = [e for e in evs if e["etype"] == "observability_failure" and "app" in e["resource"]]
        never = [e for e in evs if e["etype"] == "observability_failure" and e["resource"] == "db-agent"]
        assert silent and never and "not proof of health" in never[0]["payload"] or "tampering" in silent[0]["payload"]
        st = c.get("/v1/status", headers=H).json()
        assert {s["name"]: s["state"] for s in st["sources"]}["app"] == "silent"
        post(c, "/v1/heartbeat", "app", {})
        assert "source_recovered" in [e["etype"] for e in c.get("/v1/events", headers=H).json()]


def test_independent_alert_delivery_retry_and_confirmation(tmp_path):
    got = []

    class Hd(http.server.BaseHTTPRequestHandler):
        fail = 2

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if Hd.fail > 0:
                Hd.fail -= 1
                self.send_response(500)
            else:
                got.append(json.loads(body))
                self.send_response(200)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Hd)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with TestClient(mk(tmp_path, webhooks=[f"http://127.0.0.1:{srv.server_port}/hook"])) as c:
        post(c, "/v1/ingest", "app", {"events": [ev(1, "CRITICAL", "db_audit_tamper")]})
        for _ in range(60):
            if any(g["severity"] == "CRITICAL" for g in got):
                break
            time.sleep(0.2)
        assert any(g["severity"] == "CRITICAL" and "db_audit_tamper" in g["title"] for g in got)
        d = c.get("/v1/alerts", headers=H).json()["deliveries"]
        assert any(x["channel"] == "webhook" and x["status"] == "confirmed" for x in d) and any(x["attempts"] >= 2 for x in d)
        assert any(x["channel"] == "file" for x in d) and (tmp_path / "out.jsonl").read_text().count("db_audit_tamper") >= 1
    srv.shutdown()


def test_failed_delivery_escalates_and_is_recorded(tmp_path):
    with TestClient(mk(tmp_path, webhooks=["http://127.0.0.1:1/dead"], escalation=["http://127.0.0.1:1/dead2"])) as c:
        post(c, "/v1/ingest", "app", {"events": [ev(1, "HIGH", "x")]})
        for _ in range(80):
            if "alert_delivery_failed" in [e["etype"] for e in c.get("/v1/events", headers=H).json()]:
                break
            time.sleep(0.25)
        assert "alert_delivery_failed" in [e["etype"] for e in c.get("/v1/events", headers=H).json()]


def test_containment_requires_approval_for_restore_and_is_recorded(tmp_path):
    with TestClient(mk(tmp_path)) as c:
        assert c.post("/v1/containment", json={"action": "unfreeze_writes"}, headers=H).status_code == 400
        assert c.post("/v1/containment", json={"action": "rm -rf"}, headers=H).status_code == 400
        r = c.post("/v1/containment", json={"action": "freeze_writes", "reason": "test"}, headers=H).json()
        assert r["delivered"] is False  # honest: control endpoint not configured
        t = [e["etype"] for e in c.get("/v1/events", headers=H).json()]
        assert "containment_requested" in t and "containment_result" in t
        assert c.post("/v1/containment", json={"action": "unfreeze_writes", "approved_by": "alice"}, headers=H).status_code == 200


def test_production_refuses_weak_config():
    with pytest.raises(RuntimeError):
        create_app({"env": "production", "db": ":memory:", "sources": {}, "checkpoint_key": "", "admin_token": "", "status_token": "", "alert_secret": ""})
