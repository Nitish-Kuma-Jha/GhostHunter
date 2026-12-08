"""Containment enforcement inside the app. Commands are accepted ONLY when signed by the independent Ghost service
(HMAC with SENTINELX_CONTROL_SECRET, 120 s freshness window, single-use nonce). The app has NO endpoint or code path
to lift a freeze by itself; restoration also needs a signed, approved command from Ghost (or operator action on the host)."""

import hashlib
import hmac
import json
import threading
import time
from pathlib import Path

from ..core import security
from ..core.config import get_settings
from . import pipeline

state: dict = {"frozen": False, "revoked_before": 0.0, "isolated_collectors": [], "ingest_isolated": False}
_nonces: dict[str, float] = {}
_lock = threading.Lock()
COMMANDS = {"freeze_writes", "unfreeze_writes", "revoke_sessions", "isolate_collector", "restore_collector", "isolate_ingest", "restore_ingest"}


def _path() -> Path:
    return Path(get_settings().control_state)


def load() -> None:
    try:
        state.update(json.loads(_path().read_text()))
    except (OSError, ValueError):
        pass
    security.revoked_before = float(state.get("revoked_before", 0.0))


def reset_for_tests() -> None:
    state.update(frozen=False, revoked_before=0.0, isolated_collectors=[], ingest_isolated=False)
    security.revoked_before = 0.0
    _nonces.clear()


def _save() -> None:
    p = _path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state))
    security.revoked_before = float(state["revoked_before"])


def verify_and_apply(body: bytes, ts: str, sig: str) -> dict:
    secret = get_settings().control_secret
    if len(secret) < 24:
        raise PermissionError("control channel disabled (SENTINELX_CONTROL_SECRET not set)")
    try:
        fresh = abs(time.time() - float(ts)) <= 120
    except ValueError:
        fresh = False
    exp = hmac.new(secret.encode(), f"{ts}.{hashlib.sha256(body).hexdigest()}".encode(), hashlib.sha256).hexdigest()
    if not fresh or not hmac.compare_digest(exp, sig):
        pipeline.app_event("control", "control_rejected", "HIGH", "Invalid/expired signature on containment command", ghost="app")
        raise PermissionError("invalid signature")
    cmd = json.loads(body)
    with _lock:
        nonce = str(cmd.get("nonce", ""))
        _nonces.update({k: v for k, v in _nonces.items() if time.time() - v < 600})
        if not nonce or nonce in _nonces:
            raise PermissionError("replayed command")
        _nonces[nonce] = time.time()
        a, tgt = cmd.get("action"), str(cmd.get("target", ""))[:100]
        if a not in COMMANDS:
            raise ValueError("unknown action")
        if a == "freeze_writes":
            state["frozen"] = True
        elif a == "unfreeze_writes":
            state["frozen"] = False
        elif a == "revoke_sessions":
            state["revoked_before"] = time.time()
        elif a == "isolate_collector" and tgt and tgt not in state["isolated_collectors"]:
            state["isolated_collectors"].append(tgt)
        elif a == "restore_collector":
            state["isolated_collectors"] = [x for x in state["isolated_collectors"] if x != tgt]
        elif a == "isolate_ingest":
            state["ingest_isolated"] = True
        elif a == "restore_ingest":
            state["ingest_isolated"] = False
        _save()
    pipeline.app_event(
        "control",
        f"containment_{a}",
        "HIGH",
        f"Containment applied: {a} {tgt}",
        tgt,
        {"reason": str(cmd.get("reason", ""))[:200]},
        ghost="app",
        verification="verified",
    )
    return {"applied": a, "target": tgt, "state": {k: state[k] for k in ("frozen", "ingest_isolated", "isolated_collectors")}}


def writes_blocked(method: str, path: str) -> bool:
    return state["frozen"] and method not in ("GET", "HEAD", "OPTIONS") and path not in ("/api/v1/auth/login", "/internal/control")
