#!/usr/bin/env python3
"""End-to-end verification with REAL separate processes (app, Ghost, webhook receiver). Run: python scripts/e2e_check.py
Proves: out-of-band DB tamper -> agent finding -> signed delivery to Ghost -> independent alert -> auto-containment (revoke sessions)
-> manual freeze -> approval-gated restore -> chain verification. Uses temp dirs and random ports."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
tmp = Path(tempfile.mkdtemp(prefix="gh_e2e_"))
free = lambda: (lambda s: (s.bind(("127.0.0.1", 0)), s.getsockname()[1], s.close())[1])(socket.socket())  # noqa: E731
APP, GHOST, HOOK = free(), free(), free()
SRC = {s: (s[:3] * 20)[:36] for s in ("app", "db-agent", "backend-agent", "unified-agent")}
ADMIN_T, STATUS_T, CTRL = "A" * 40, "S" * 40, "C" * 40
procs: list[subprocess.Popen] = []
ok = True


def check(name, cond, extra=""):
    global ok
    ok &= bool(cond)
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))


def http(method, url, data=None, headers=None, form=False):
    body = None if data is None else (urllib.parse.urlencode(data).encode() if form else json.dumps(data).encode())
    h = {**(headers or {}), **({} if form or data is None else {"Content-Type": "application/json"})}
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=h, method=method), timeout=15) as r:  # noqa: S310
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def wait(url, tries=80):
    for _ in range(tries):
        try:
            urllib.request.urlopen(url, timeout=1)  # noqa: S310
            return True
        except Exception:  # noqa: BLE001
            time.sleep(0.25)
    return False


hook_code = f"""
import http.server, json
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        b = self.rfile.read(int(self.headers['Content-Length'])); open(r'{tmp}/hook.jsonl','a').write(b.decode()+'\\n'); self.send_response(200); self.end_headers()
    def log_message(self,*a): pass
http.server.HTTPServer(('127.0.0.1',{HOOK}),H).serve_forever()
"""
try:
    procs.append(subprocess.Popen([sys.executable, "-c", hook_code]))
    genv = {
        **os.environ,
        "GHOST_ENV": "production",
        "GHOST_DB": str(tmp / "ghost.db"),
        "GHOST_SOURCES": json.dumps(SRC),
        "GHOST_CHECKPOINT_KEY": "K" * 40,
        "GHOST_ADMIN_TOKEN": ADMIN_T,
        "GHOST_STATUS_TOKEN": STATUS_T,
        "GHOST_ALERT_SECRET": "X" * 40,
        "GHOST_ALERT_WEBHOOKS": f"http://127.0.0.1:{HOOK}/h",
        "GHOST_OUTBOX_FILE": str(tmp / "alerts.jsonl"),
        "GHOST_CONTROL_URL": f"http://127.0.0.1:{APP}/internal/control",
        "GHOST_CONTROL_SECRET": CTRL,
        "GHOST_AUTO_CONTAIN": "1",
        "GHOST_HEARTBEAT_FILE": str(tmp / "hb"),
        "GHOST_WATCH_INTERVAL": "2",
    }
    procs.append(
        subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "ghost_informer.server:app", "--port", str(GHOST), "--log-level", "error"], cwd=ROOT / "ghost", env=genv
        )
    )
    aenv = {
        **os.environ,
        "SENTINELX_ENV": "development",
        "SENTINELX_DATABASE_URL": f"sqlite:///{tmp}/app.db",
        "SENTINELX_ADMIN_PASSWORD": "E2e-Admin-Pass-123!",
        "SENTINELX_MODELS_DIR": str(tmp / "m"),
        "SENTINELX_GHOST_URL": f"http://127.0.0.1:{GHOST}",
        "SENTINELX_GHOST_SECRETS": json.dumps(SRC),
        "SENTINELX_GHOST_STATUS_TOKEN": STATUS_T,
        "SENTINELX_CONTROL_SECRET": CTRL,
        "SENTINELX_CONTROL_STATE": str(tmp / "control.json"),
    }
    check("ghost starts", wait(f"http://127.0.0.1:{GHOST}/health"))
    procs.append(
        subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(APP), "--log-level", "error"], cwd=ROOT / "backend", env=aenv)
    )
    check("app starts", wait(f"http://127.0.0.1:{APP}/health"))
    A = f"http://127.0.0.1:{APP}"
    G = f"http://127.0.0.1:{GHOST}"
    GH = {"Authorization": "Bearer " + ADMIN_T}
    _, tok = http("POST", A + "/api/v1/auth/login", {"username": "admin", "password": "E2e-Admin-Pass-123!"}, form=True)
    H = {"Authorization": "Bearer " + tok["access_token"]}
    http("POST", A + "/api/v1/users", {"username": "mallory", "password": "Mallory-Pass-1234", "role": "viewer"}, H)
    time.sleep(2)
    st, s = http("GET", G + "/v1/status", headers={"Authorization": "Bearer " + STATUS_T})
    check("ghost receives events from the app (independent store)", st == 200 and s["head_seq"] > 3, s)
    check("status token cannot read evidence", http("GET", G + "/v1/events", headers={"Authorization": "Bearer " + STATUS_T})[0] == 401)
    check("app has no way to administer ghost (app login is not a ghost token)", http("GET", G + "/v1/events", headers=H)[0] == 401)
    time.sleep(1.2)
    # attacker edits the DB directly (no app involved): grant mallory admin
    import sqlite3

    c = sqlite3.connect(tmp / "app.db")
    c.execute("UPDATE users SET role='admin' WHERE username='mallory'")
    c.commit()
    c.close()
    code, rec = http("POST", A + "/api/v1/agents/db/reconcile", headers=H)
    check("db agent detects out-of-band privilege change", "privilege_escalation_out_of_band" in rec.get("findings", []), rec)
    for _ in range(40):  # ghost policy -> signed revoke_sessions command -> app
        time.sleep(0.5)
        if http("GET", A + "/api/v1/auth/me", headers=H)[0] == 401:
            break
    check("ghost auto-containment revoked all sessions (signed command)", http("GET", A + "/api/v1/auth/me", headers=H)[0] == 401)
    evs = http("GET", G + "/v1/events?limit=200", headers=GH)[1]
    types = [e["etype"] for e in evs]
    check(
        "ghost recorded finding + containment actions",
        "privilege_escalation_out_of_band" in types and "containment_requested" in types and "containment_result" in types,
    )
    check("containment was actually delivered", any(e["etype"] == "containment_result" and '"delivered":true' in e["payload"] for e in evs))
    hook = (tmp / "hook.jsonl").read_text() if (tmp / "hook.jsonl").exists() else ""
    check("independent alert delivered to separate channel", "privilege_escalation_out_of_band" in hook and "CRITICAL" in hook)
    time.sleep(1.2)  # tokens issued in the same second as the revocation are (correctly) rejected
    _, tok = http("POST", A + "/api/v1/auth/login", {"username": "admin", "password": "E2e-Admin-Pass-123!"}, form=True)
    H = {"Authorization": "Bearer " + tok["access_token"]}
    # manual freeze from the Ghost admin API
    print("  freeze:", http("POST", G + "/v1/containment", {"action": "freeze_writes", "reason": "e2e"}, GH)[1].get("delivered"))
    check(
        "writes are suspended, reads still work",
        http("POST", A + "/api/v1/incidents", {"title": "x y z"}, H)[0] == 503 and http("GET", A + "/api/v1/overview", headers=H)[0] == 200,
    )
    check("restore without approval is refused", http("POST", G + "/v1/containment", {"action": "unfreeze_writes"}, GH)[0] == 400)
    http("POST", G + "/v1/containment", {"action": "unfreeze_writes", "approved_by": "security-lead"}, GH)
    check("restore with approval resumes writes", http("POST", A + "/api/v1/incidents", {"title": "after restore"}, H)[0] == 201)
    v = http("GET", G + "/v1/verify", headers=GH)[1]
    check("ghost hash chain verifies", v["ok"] and v["events"] > 10, v)
    _, o = http("GET", A + "/api/v1/security/overview", headers=H)
    check("overview reports ghost state from the real service", o["components"]["ghost"]["status"] in ("healthy", "degraded"), o["components"]["ghost"])
    # stop Ghost: app must report UNAVAILABLE, never healthy
    procs[1].terminate()
    procs[1].wait(10)
    time.sleep(1)
    _, o = http("GET", A + "/api/v1/security/overview", headers=H)
    check("ghost outage is reported as unavailable (not healthy)", o["components"]["ghost"]["status"] == "unavailable")
finally:
    for p in procs:
        p.terminate()
print("\nE2E RESULT:", "ALL CHECKS PASSED" if ok else "FAILURES PRESENT")
sys.exit(0 if ok else 1)
