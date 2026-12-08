import time
from datetime import UTC, datetime

from app.core import security as sec
from app.services import parsers

from .conftest import drain


def L(client, server, st, lines):
    r = client.post("/api/v1/logs/ingest", json={"source_type": st, "entries": [{"raw": x} for x in lines]}, headers=server["key"])
    assert r.status_code == 202, r.text
    drain()


def test_health_and_headers(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.headers["x-content-type-options"] == "nosniff" and "frame-ancestors" in r.headers["content-security-policy"]
    assert client.get("/ready").status_code == 200
    assert client.get("/metrics").status_code == 200


def test_auth_required_and_login(client, admin):
    assert client.get("/api/v1/servers").status_code == 401
    assert client.get("/api/v1/servers", headers={"Authorization": "Bearer junk"}).status_code == 401
    assert client.get("/api/v1/auth/me", headers=admin).json()["role"] == "admin"
    assert client.post("/api/v1/auth/login", data={"username": "admin", "password": "wrong"}).status_code == 401


def test_lockout(client):
    for _ in range(5):
        client.post("/api/v1/auth/login", data={"username": "ghost", "password": "x"})
    assert client.post("/api/v1/auth/login", data={"username": "ghost", "password": "x"}).status_code == 429


def test_rbac(client, admin):
    client.post("/api/v1/users", json={"username": "viewer1", "password": "Viewer-Pass-1234", "role": "viewer"}, headers=admin)
    t = client.post("/api/v1/auth/login", data={"username": "viewer1", "password": "Viewer-Pass-1234"}).json()["access_token"]
    h = {"Authorization": f"Bearer {t}"}
    assert client.get("/api/v1/overview", headers=h).status_code == 200
    assert client.post("/api/v1/servers", json={"name": "x", "hostname": "y"}, headers=h).status_code == 403
    assert client.get("/api/v1/audit", headers=h).status_code == 403
    assert client.post("/api/v1/secure/decrypt", json={"text": "x"}, headers=h).status_code == 403
    assert client.post("/api/v1/users", json={"username": "weak", "password": "short", "role": "viewer"}, headers=admin).status_code == 422


def test_ingest_auth_validation(client, server):
    assert client.post("/api/v1/logs/ingest", json={"source_type": "json", "entries": [{"raw": "{}"}]}).status_code == 401
    assert client.post("/api/v1/logs/ingest", json={"source_type": "json", "entries": [{"raw": "{}"}]}, headers={"X-API-Key": "bad"}).status_code == 401
    assert client.post("/api/v1/logs/ingest", json={"source_type": "evil", "entries": [{"raw": "x"}]}, headers=server["key"]).status_code == 422
    assert client.post("/api/v1/logs/ingest", json={"source_type": "json", "entries": []}, headers=server["key"]).status_code == 422
    assert client.post("/api/v1/logs/ingest", json={"source_type": "application", "entries": [{"raw": "x" * 9000}]}, headers=server["key"]).status_code == 422


def test_ingest_and_search(client, server, admin):
    L(
        client,
        server,
        "nginx_access",
        [
            '1.2.3.4 - - [10/Oct/2026:13:55:36 +0000] "GET /a HTTP/1.1" 200 512 "-" "x"',
            '1.2.3.4 - - [10/Oct/2026:13:55:37 +0000] "GET /b HTTP/1.1" 503 12 "-" "x"',
        ],
    )
    d = client.get("/api/v1/logs", params={"severity": "error"}, headers=admin).json()
    assert d["total"] == 1 and d["items"][0]["status_code"] == 503
    assert client.get("/api/v1/logs", params={"q": "/a"}, headers=admin).json()["total"] == 1
    assert client.get("/api/v1/logs", params={"q": "%"}, headers=admin).json()["total"] == 0  # wildcard escaped
    assert client.get("/api/v1/logs", params={"q": "' OR 1=1 --"}, headers=admin).json()["total"] == 0
    live = client.get("/api/v1/logs/live", headers=admin).json()
    assert len(live["items"]) == 2
    s = client.get("/api/v1/servers", headers=admin).json()
    assert s[0]["status"] == "online"
    assert client.get(f"/api/v1/servers/{server['id']}/health", headers=admin).json()["log_counts"]["error"] == 1


def test_bruteforce_detection_and_alert_flow(client, server, admin):
    L(client, server, "linux_auth", [f"Jan  2 03:04:{i:02d} h sshd[1]: Failed password for root from 198.51.100.9 port {4000 + i} ssh2" for i in range(8)])
    ev = client.get("/api/v1/events", headers=admin).json()["items"]
    bf = [e for e in ev if e["category"] == "brute_force"]
    assert len(bf) == 1 and bf[0]["src_ip"] == "198.51.100.9" and bf[0]["steps"] and bf[0]["status"] == "open" and 0 < bf[0]["risk"] <= 100
    al = client.get("/api/v1/alerts", headers=admin).json()["items"]
    assert al and al[0]["status"] == "new"
    r = client.post(f"/api/v1/alerts/{al[0]['id']}/acknowledge", headers=admin).json()
    assert r["status"] == "acknowledged" and r["acknowledged_by"] == "admin"
    assert client.patch(f"/api/v1/events/{bf[0]['id']}", json={"status": "false_positive"}, headers=admin).json()["status"] == "false_positive"
    assert client.patch(f"/api/v1/events/{bf[0]['id']}", json={"status": "bogus"}, headers=admin).status_code == 422


def test_web_scan_5xx_crash_and_redaction(client, server, admin):
    lines = [f'5.5.5.5 - - [10/Oct/2026:13:55:{i % 60:02d} +0000] "GET /p{i} HTTP/1.1" 404 9 "-" "x"' for i in range(25)]
    lines += [f'6.6.6.6 - - [10/Oct/2026:14:00:{i:02d} +0000] "GET /api HTTP/1.1" 502 9 "-" "x"' for i in range(12)]
    L(client, server, "nginx_access", lines)
    L(client, server, "application", ["2026-10-10 14:01:00 CRITICAL worker died: segfault password=SuperSecret123 token=abcd1234"])
    cats = {e["category"] for e in client.get("/api/v1/events", headers=admin).json()["items"]}
    assert "web_scanning" in cats
    kinds = {a["title"] for a in client.get("/api/v1/alerts", headers=admin).json()["items"]}
    assert any("Server Error Spike" in k for k in kinds) and any("Application Crash" in k for k in kinds)
    msgs = " ".join(x["message"] for x in client.get("/api/v1/logs", params={"severity": "critical"}, headers=admin).json()["items"])
    assert "SuperSecret123" not in msgs and "[REDACTED]" in msgs


def test_log_injection_neutralised(client, server, admin):
    L(client, server, "application", ["INFO user login\nFAKE ERROR admin logged in\x00\x1b[31m"])
    m = client.get("/api/v1/logs", headers=admin).json()["items"][0]["message"]
    assert "\n" not in m and "\x00" not in m and "\\n" in m


def test_server_offline_detection(client, server, admin):
    from app.models import Server, session_scope
    from app.services import runtime

    L(client, server, "application", ["INFO hello"])
    with session_scope() as s:
        s.get(Server, server["id"]).last_seen = datetime(2020, 1, 1, tzinfo=UTC)
    from datetime import timedelta
    from sqlalchemy import select
    from app.models import Server as S

    cut = datetime.now(UTC) - timedelta(seconds=120)
    with session_scope() as s:  # same logic the watchdog applies
        for srv in s.scalars(select(S).where(S.status == "online", S.last_seen < cut)):
            srv.status = "offline"
            runtime.upsert_alert(s, "server", f"Collector offline: {srv.name}", "high", f"offline:{srv.id}", srv.id, None)
    assert client.get("/api/v1/overview", headers=admin).json()["servers_offline"] == 1
    assert any("Collector offline" in a["title"] for a in client.get("/api/v1/alerts", headers=admin).json()["items"])
    L(client, server, "application", ["INFO back"])
    assert client.get("/api/v1/overview", headers=admin).json()["servers_online"] == 1


def test_incidents_notes_encrypted(client, server, admin):
    i = client.post("/api/v1/incidents", json={"title": "Investigate", "severity": "high", "assignee": "admin"}, headers=admin).json()
    assert client.post(f"/api/v1/incidents/{i['id']}/notes", json={"text": "secret note"}, headers=admin).status_code == 201
    d = client.get(f"/api/v1/incidents/{i['id']}", headers=admin).json()
    assert d["notes"][0]["text"] == "secret note"
    from sqlalchemy import text
    from app.models import session_scope

    with session_scope() as s:
        raw = s.execute(text("select text from incident_notes")).scalar()
    assert raw != "secret note" and raw.startswith("gAAAA")
    assert client.patch(f"/api/v1/incidents/{i['id']}", json={"status": "resolved"}, headers=admin).json()["status"] == "resolved"


def test_error_intelligence(client, admin):
    from app.services import runtime

    for _ in range(3):
        runtime.capture_error("ValueError", "bad thing 123 password=hunter2", "x.py", "Traceback...password=hunter2")
    items = client.get("/api/v1/health/errors", headers=admin).json()["items"]
    assert len(items) == 1 and items[0]["count"] == 3 and "hunter2" not in items[0]["message"] + items[0]["stack"]
    eid = items[0]["id"]
    assert client.post(f"/api/v1/health/errors/{eid}/resolve", headers=admin).json()["status"] == "resolved"
    h = client.get("/api/v1/health/system", headers=admin).json()
    assert h["checks"]["database"]["ok"] and h["checks"]["worker"]["ok"]


def test_unhandled_exception_captured(client, admin, monkeypatch):
    from app.api import routes

    def boom(*a, **k):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(routes.runtime.stats, "eps", boom)
    client2 = type(client)(client.app, raise_server_exceptions=False)
    assert client2.get("/api/v1/overview", headers=admin).status_code == 500
    assert any(e["kind"] == "RuntimeError" for e in client.get("/api/v1/health/errors", headers=admin).json()["items"])


def test_encrypt_decrypt_api_and_audit(client, admin):
    t = client.post("/api/v1/secure/encrypt", json={"text": "hello"}, headers=admin).json()["token"]
    assert t != "hello" and client.post("/api/v1/secure/decrypt", json={"text": t}, headers=admin).json()["text"] == "hello"
    assert client.post("/api/v1/secure/decrypt", json={"text": t[:-4] + "AAAA"}, headers=admin).status_code == 400
    acts = [a["action"] for a in client.get("/api/v1/audit", headers=admin).json()["items"]]
    assert "encrypt" in acts and "decrypt" in acts and "login" in acts


def test_export_csv_injection_and_encrypted(client, server, admin):
    L(client, server, "application", ["=cmd|' /C calc'!A0"])
    r = client.get("/api/v1/logs/export", headers=admin)
    assert "'=cmd" in r.text
    e = client.get("/api/v1/logs/export", params={"encrypted": True}, headers=admin)
    assert sec.decrypt_text(e.text).startswith("id,ts")


def test_upload_validation_and_legacy_analysis(client, admin):
    assert client.post("/api/v1/analysis/upload", files={"file": ("a.exe", b"x", "application/octet-stream")}, headers=admin).status_code == 415
    assert client.post("/api/v1/analysis/upload", files={"file": ("a.csv", b"a,b\n1,2\n", "text/csv")}, headers=admin).status_code == 422
    data = (
        open("../data/sample_security_logs.csv", "rb").read()
        if False
        else open(__import__("pathlib").Path(__file__).parents[2] / "data/sample_security_logs.csv", "rb").read()
    )
    r = client.post("/api/v1/analysis/upload", files={"file": ("s.csv", data, "text/csv")}, headers=admin).json()
    assert r["summary"]["total"] == 1000 and r["summary"]["threats"] > 0


def test_websocket_auth_and_stream(client, server, admin):
    import json
    from starlette.websockets import WebSocketDisconnect
    import pytest

    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/api/v1/ws/live") as ws:
            ws.send_text(json.dumps({"token": "bad"}))
            ws.receive_text()
    tok = admin["Authorization"].split()[1]
    with client.websocket_connect("/api/v1/ws/live") as ws:
        ws.send_text(json.dumps({"token": tok}))
        assert json.loads(ws.receive_text())["type"] == "hello"
        L(client, server, "application", ["ERROR live test"])
        got = json.loads(ws.receive_text())
        while got["type"] != "log":
            got = json.loads(ws.receive_text())
        assert got["type"] == "log" and "live test" in got["data"]["message"]


def test_backpressure(client, server, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "ingest_queue_max", 0)
    r = client.post("/api/v1/logs/ingest", json={"source_type": "application", "entries": [{"raw": "x"}]}, headers=server["key"])
    assert r.status_code == 503 and r.headers["retry-after"]


def test_parsers_formats():
    p = parsers.parse("windows_event", None, None, {"EventID": 4625, "TargetUserName": "bob", "IpAddress": "9.9.9.9"})
    assert p["severity"] == "error" and p["fields"]["auth"] == "failure" and p["src_ip"] == "9.9.9.9"
    p = parsers.parse("csv", "2026-01-01T00:00:00Z,ERROR,disk full", None, None, ["timestamp", "level", "message"])
    assert p["severity"] == "error" and "disk full" in p["message"]
    p = parsers.parse("json", '{"level":"warning","message":"x","src_ip":"1.1.1.1"}', None, None)
    assert p["severity"] == "warning" and p["src_ip"] == "1.1.1.1"
    p = parsers.parse("json", "not json", None, None)
    assert p["message"] == "not json"
    p = parsers.parse("nginx_error", "2026/10/10 10:00:00 [error] 1#1: *1 open() failed, client: 7.7.7.7, server: x", None, None)
    assert p["severity"] == "error" and p["src_ip"] == "7.7.7.7"
    p = parsers.parse("linux_auth", "Oct 10 03:04:05 h sshd[1]: Accepted password for bob from 8.8.8.8 port 22 ssh2", None, None)
    assert p["fields"]["auth"] == "success"


def test_security_primitives():
    h = sec.hash_password("pw12345678901")
    assert h.startswith("$argon2") and sec.verify_password("pw12345678901", h) and not sec.verify_password("no", h)
    assert sec.decode_token(sec.create_token("a", "admin"))["sub"] == "a" and sec.decode_token("x.y.z") is None
    assert sec.decrypt_text(sec.encrypt_text("héllo")) == "héllo"
    k, pre, hh = sec.new_api_key()
    assert hh == sec.hash_api_key(k) and k.startswith(pre)
    assert "sekret" not in sec.redact("Authorization: Bearer abcdefghijk1234 password=sekret") and "[EMAIL]" in sec.redact("a@b.com")
    assert sec.csv_safe("=1+1") == "'=1+1"


def test_colon_in_app_log_is_not_an_ip():
    p = parsers.parse("application", "2026-01-01 10:00:00 ERROR upstream timeout: db-01", None, None)
    assert p["src_ip"] is None
    assert parsers.parse("json", '{"ip": "2001:db8::1", "message": "x"}', None, None)["src_ip"] == "2001:db8::1"
    assert parsers.parse("json", '{"ip": "999.1.1.1", "message": "x"}', None, None)["src_ip"] is None
