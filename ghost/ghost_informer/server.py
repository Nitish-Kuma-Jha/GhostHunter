"""Ghost Event Informer service (independent process, own DB/credentials). Run: uvicorn ghost_informer.server:app --port 9000"""

import hashlib
import hmac
import json
import os
import threading
import time
import urllib.request
import uuid
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse

from .alerts import Alerts
from .store import SEVS, Store, now_iso

STATIC = Path(__file__).parent / "static"
ACTIONS = {"freeze_writes", "unfreeze_writes", "revoke_sessions", "isolate_collector", "restore_collector", "isolate_ingest", "restore_ingest"}
RESTORE = {"unfreeze_writes", "restore_collector", "restore_ingest"}
POLICY = {
    "bulk_delete_verified": "freeze_writes",
    "audit_tamper": "freeze_writes",
    "forged_scheduled_task": "freeze_writes",
    "privilege_escalation_out_of_band": "revoke_sessions",
}


def env_cfg() -> dict:
    e = os.environ.get
    lst = lambda k: [x.strip() for x in e(k, "").split(",") if x.strip()]  # noqa: E731
    return {
        "env": e("GHOST_ENV", "production"),
        "db": e("GHOST_DB", "./ghost.db"),
        "sources": json.loads(e("GHOST_SOURCES", "{}")),
        "checkpoint_key": e("GHOST_CHECKPOINT_KEY", ""),
        "admin_token": e("GHOST_ADMIN_TOKEN", ""),
        "status_token": e("GHOST_STATUS_TOKEN", ""),
        "webhooks": lst("GHOST_ALERT_WEBHOOKS"),
        "escalation": lst("GHOST_ESCALATION_WEBHOOKS"),
        "emails": lst("GHOST_ALERT_EMAILS"),
        "alert_secret": e("GHOST_ALERT_SECRET", ""),
        "smtp_host": e("GHOST_SMTP_HOST", ""),
        "smtp_port": int(e("GHOST_SMTP_PORT", "587")),
        "smtp_user": e("GHOST_SMTP_USER", ""),
        "smtp_pass": e("GHOST_SMTP_PASS", ""),
        "smtp_from": e("GHOST_SMTP_FROM", "ghost@localhost"),
        "outbox_file": e("GHOST_OUTBOX_FILE", "./ghost_alerts.jsonl"),
        "min_alert": e("GHOST_MIN_ALERT", "HIGH"),
        "heartbeat_timeout": float(e("GHOST_HEARTBEAT_TIMEOUT", "90")),
        "watch_interval": float(e("GHOST_WATCH_INTERVAL", "15")),
        "checkpoint_interval": float(e("GHOST_CHECKPOINT_INTERVAL", "300")),
        "verify_interval": float(e("GHOST_VERIFY_INTERVAL", "600")),
        "control_url": e("GHOST_CONTROL_URL", ""),
        "control_secret": e("GHOST_CONTROL_SECRET", ""),
        "auto_contain": e("GHOST_AUTO_CONTAIN", "0") == "1",
        "retry_base": 5.0,
        "heartbeat_file": e("GHOST_HEARTBEAT_FILE", "./ghost.heartbeat"),
    }


def create_app(cfg: dict | None = None) -> FastAPI:
    cfg = cfg or env_cfg()
    if cfg["env"] != "test":
        for k in ("checkpoint_key", "admin_token", "status_token", "alert_secret"):
            if len(cfg[k]) < 24:
                raise RuntimeError(f"GHOST_{k.upper()} must be set (>=24 chars)")
        if not cfg["sources"] or any(len(v) < 24 for v in cfg["sources"].values()):
            raise RuntimeError("GHOST_SOURCES must define per-source secrets (>=24 chars)")
    store = Store(cfg["db"], cfg["checkpoint_key"] or "test-key")
    alerts = Alerts(store, cfg)
    started = time.time()
    stop = threading.Event()
    recent_contain: dict[str, float] = {}
    min_idx = SEVS.index(cfg["min_alert"])

    def containment(action: str, target: str, reason: str, actor: str, approved_by: str | None = None) -> dict:
        if action not in ACTIONS:
            raise HTTPException(400, "Unknown action")
        if action in RESTORE and not approved_by:
            raise HTTPException(400, "Restoration requires explicit authorized approval (approved_by)")
        cmd = {"action": action, "target": target, "reason": reason[:200], "nonce": uuid.uuid4().hex, "ts": time.time(), "actor": actor}
        store.own("containment_requested", "HIGH", {**cmd, "approved_by": approved_by}, resource=target or action)
        result: dict = {"delivered": False, "detail": "control endpoint not configured"}
        if cfg["control_url"] and cfg["control_secret"] and cfg["control_url"].startswith(("http://", "https://")):
            body = json.dumps(cmd).encode()
            sig = hmac.new(cfg["control_secret"].encode(), f"{cmd['ts']}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest()
            req = urllib.request.Request(  # noqa: S310  # nosec B310
                cfg["control_url"], data=body, headers={"Content-Type": "application/json", "X-Ghost-Timestamp": str(cmd["ts"]), "X-Ghost-Signature": sig}
            )
            try:
                with urllib.request.urlopen(req, timeout=8) as r:  # noqa: S310  # nosec B310
                    result = {"delivered": 200 <= r.status < 300, "detail": r.read(300).decode(errors="replace")}
            except Exception as ex:  # noqa: BLE001
                result = {"delivered": False, "detail": f"control delivery failed: {str(ex)[:150]}"}
        store.own("containment_result", "INFO" if result["delivered"] else "HIGH", {"action": action, "target": target, **result}, resource=target or action)
        return result

    def on_event(seq: int, ev: dict) -> None:
        if SEVS.index(ev["severity"]) >= min_idx:
            alerts.create(seq, ev)
        pol = POLICY.get(ev["etype"])
        if (
            pol
            and cfg["auto_contain"]
            and ev["severity"] == "CRITICAL"
            and ev["verification"] == "verified"
            and time.time() - recent_contain.get(ev["etype"], 0) > 600
        ):
            recent_contain[ev["etype"]] = time.time()
            threading.Thread(
                target=containment, args=(pol, ev.get("resource", ""), f"auto policy for {ev['etype']} (seq {seq})", "policy-engine"), daemon=True
            ).start()

    store.on_event = on_event

    def watchdog() -> None:
        last_cp = last_ver = 0.0
        flagged: set[str] = set()
        while not stop.wait(cfg["watch_interval"]):
            try:
                now = time.time()
                for name in cfg["sources"]:
                    r = store.q("SELECT state,last_seen FROM sources WHERE name=?", (name,))
                    if not r or r[0]["last_seen"] is None:
                        if now - started > cfg["heartbeat_timeout"] and f"nv:{name}" not in flagged:
                            flagged.add(f"nv:{name}")
                            store.q("INSERT INTO sources(name,state) VALUES(?,'never_seen') ON CONFLICT(name) DO NOTHING", (name,))
                            store.own(
                                "observability_failure",
                                "HIGH",
                                {"source": name, "state": "never_seen", "note": "No contact since Informer start. Telemetry UNAVAILABLE; not proof of health."},
                                resource=name,
                            )
                    elif r[0]["state"] == "healthy" and now - r[0]["last_seen"] > cfg["heartbeat_timeout"]:
                        store.q("UPDATE sources SET state='silent' WHERE name=?", (name,))
                        store.own(
                            "observability_failure",
                            "HIGH",
                            {
                                "source": name,
                                "state": "silent",
                                "silent_for_s": round(now - r[0]["last_seen"]),
                                "note": "Source stopped reporting: outage or suspected tampering.",
                            },
                            resource=name,
                        )
                if now - last_cp >= cfg["checkpoint_interval"]:
                    last_cp = now
                    store.checkpoint()
                if now - last_ver >= cfg["verify_interval"]:
                    last_ver = now
                    v = store.verify()
                    key = "|".join(v["problems"])
                    if not v["ok"] and key not in flagged:
                        flagged.add(key)
                        store.own("chain_verification_failed", "CRITICAL", {"problems": v["problems"][:5]})
                Path(cfg["heartbeat_file"]).write_text(str(now))
            except Exception as ex:  # noqa: BLE001
                try:
                    store.own("ghost_internal_error", "HIGH", {"error": str(ex)[:150]})
                except Exception as ex2:  # noqa: BLE001
                    Path(cfg["heartbeat_file"] + ".err").write_text(f"{ex}; {ex2}"[:300])

    app = FastAPI(title="Ghost Event Informer", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.store, app.state.alerts, app.state.cfg, app.state.stop = store, alerts, cfg, stop

    @app.on_event("startup")
    def _start() -> None:
        store.own("ghost_started", "INFO", {"pid": os.getpid(), "sources": list(cfg["sources"])})
        for fn in (alerts.loop, watchdog):
            threading.Thread(target=fn, daemon=True).start()

    @app.on_event("shutdown")
    def _stop() -> None:
        stop.set()
        alerts.stop.set()
        store.own("ghost_stopped", "MEDIUM", {"note": "clean shutdown"})

    @app.middleware("http")
    async def hdr(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.update(
            {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
        )
        return resp

    async def signed(request: Request):
        name, ts, sig = request.headers.get("X-Ghost-Source", ""), request.headers.get("X-Ghost-Timestamp", ""), request.headers.get("X-Ghost-Signature", "")
        secret = cfg["sources"].get(name)
        body = await request.body()
        try:
            fresh = abs(time.time() - float(ts)) <= 300
        except ValueError:
            fresh = False
        exp = hmac.new((secret or "x").encode(), f"{ts}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest()
        if not secret or not fresh or not hmac.compare_digest(exp, sig) or len(body) > 1_000_000:
            raise HTTPException(401, "Invalid source signature")
        try:
            return name, json.loads(body or b"{}")
        except ValueError:
            raise HTTPException(400, "Invalid JSON") from None

    def bearer(role: str):
        def dep(authorization: str = Header(default="")) -> str:
            tok = authorization.removeprefix("Bearer ").strip()
            if hmac.compare_digest(tok, cfg["admin_token"] or "\0") and cfg["admin_token"]:
                return "admin"
            if role == "status" and cfg["status_token"] and hmac.compare_digest(tok, cfg["status_token"]):
                return "status"
            raise HTTPException(401, "Unauthorized")

        return dep

    @app.post("/v1/ingest")
    def ingest(auth=Depends(signed)):
        name, body = auth
        evs = body.get("events", [])
        if not isinstance(evs, list) or len(evs) > 500:
            raise HTTPException(413, "Max 500 events per batch")
        acc = dup = rej = 0
        for e in evs:
            try:
                r = store.ingest(name, e)
                acc += r == "accepted"
                dup += r == "duplicate"
            except ValueError:
                rej += 1
        return {"accepted": acc, "duplicates": dup, "rejected": rej}

    @app.post("/v1/heartbeat")
    def heartbeat(auth=Depends(signed)):
        store.touch(auth[0])
        return {"ok": True, "ts": now_iso()}

    @app.get("/health")
    def health():
        return {"status": "ok", "uptime_s": round(time.time() - started)}

    @app.get("/v1/status")
    def status(_: str = Depends(bearer("status"))):
        now = time.time()
        srcs = []
        for name in cfg["sources"]:
            r = store.q("SELECT * FROM sources WHERE name=?", (name,))
            r = r[0] if r else None
            srcs.append(
                {
                    "name": name,
                    "state": r["state"] if r else "never_seen",
                    "last_seen_s_ago": round(now - r["last_seen"]) if r and r["last_seen"] else None,
                    "last_src_seq": r["last_src_seq"] if r else 0,
                }
            )
        head = store.q("SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1")
        cp = store.q("SELECT up_to_seq,ts FROM checkpoints ORDER BY id DESC LIMIT 1")
        lv = json.loads(store.kv_get("last_verify", "null") or "null")
        return {
            "ok": True,
            "uptime_s": round(now - started),
            "sources": srcs,
            "head_seq": head[0]["seq"] if head else 0,
            "head_hash": head[0]["hash"] if head else None,
            "last_checkpoint": dict(cp[0]) if cp else None,
            "last_verify": lv,
            "alerts_new": store.q("SELECT COUNT(*) c FROM alerts WHERE status='new'")[0]["c"],
            "deliveries_failed": store.q("SELECT COUNT(*) c FROM deliveries WHERE status='failed'")[0]["c"],
            "auto_contain": cfg["auto_contain"],
            "control_configured": bool(cfg["control_url"]),
        }

    @app.get("/v1/events")
    def events(
        limit: int = Query(100, le=500),
        before_seq: int | None = None,
        severity: str | None = None,
        source: str | None = None,
        etype: str | None = None,
        _: str = Depends(bearer("admin")),
    ):
        sql, a = "SELECT * FROM events WHERE 1=1", []
        for col, v in (("severity", severity), ("source", source), ("etype", etype)):
            if v:
                sql += f" AND {col}=?"
                a.append(v)
        if before_seq:
            sql += " AND seq<?"
            a.append(before_seq)
        return [dict(r) for r in store.q(sql + " ORDER BY seq DESC LIMIT ?", (*a, limit))]

    @app.get("/v1/verify")
    def verify(_: str = Depends(bearer("admin"))):
        return store.verify()

    @app.post("/v1/checkpoint")
    def cp(_: str = Depends(bearer("admin"))):
        return store.checkpoint() or {"note": "no new events"}

    @app.get("/v1/alerts")
    def al(_: str = Depends(bearer("admin"))):
        return {
            "alerts": [dict(r) for r in store.q("SELECT * FROM alerts ORDER BY ts DESC LIMIT 200")],
            "deliveries": [dict(r) for r in store.q("SELECT * FROM deliveries ORDER BY id DESC LIMIT 200")],
        }

    @app.post("/v1/alerts/{aid}/ack")
    def ack(aid: str, who: str = Query("admin", max_length=64), _: str = Depends(bearer("admin"))):
        store.q("UPDATE alerts SET status='acknowledged', acked_by=? WHERE id=?", (who, aid))
        store.own("alert_acknowledged", "INFO", {"alert_id": aid, "by": who})
        return {"ok": True}

    @app.post("/v1/containment")
    def contain(body: dict, _: str = Depends(bearer("admin"))):
        return containment(str(body.get("action", "")), str(body.get("target", ""))[:100], str(body.get("reason", "manual")), "admin", body.get("approved_by"))

    @app.get("/admin", include_in_schema=False)
    def admin_page():
        return FileResponse(STATIC / "admin.html")

    @app.get("/admin.js", include_in_schema=False)
    def admin_js():
        return FileResponse(STATIC / "admin.js", media_type="text/javascript")

    @app.exception_handler(HTTPException)
    async def _h(_: Request, exc: HTTPException):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)

    return app


app = None if os.environ.get("GHOST_NO_AUTOAPP") else (create_app() if os.environ.get("GHOST_SOURCES") else None)
