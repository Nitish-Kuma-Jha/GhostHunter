"""GhostHunter application entrypoint."""

import json
import logging
import re
import secrets
import sys
import threading
import time
import traceback
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from sqlalchemy import select, text
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import models
from .agents import context as cx
from .agents import control, manager, pipeline
from .api import routes, routes_agents
from .core.config import get_settings
from .core.security import decode_token, hash_password, redact
from .ml import engine as ml
from .services import runtime

_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
FRONTEND = Path(__file__).resolve().parents[2] / "frontend"
REQS = Counter("sentinelx_http_requests_total", "HTTP requests", ["method", "status"])
LAT = Histogram("sentinelx_http_request_seconds", "Request latency")
QDEPTH = Gauge("sentinelx_ingest_queue_depth", "Ingest queue depth")
INGESTED = Gauge("sentinelx_events_processed", "Log events processed")


class JsonFormatter(logging.Formatter):
    def format(self, rec: logging.LogRecord) -> str:
        d = {"ts": datetime.now(UTC).isoformat(), "level": rec.levelname, "logger": rec.name, "msg": redact(rec.getMessage())}
        if rec.exc_info:
            d["exc"] = redact("".join(traceback.format_exception(*rec.exc_info)))[:4000]
        return json.dumps(d)


class ErrorCaptureHandler(logging.Handler):
    """Routes ERROR+ log records into grouped Error Intelligence (guarded against recursion)."""

    _tl = threading.local()

    def emit(self, rec: logging.LogRecord) -> None:
        if rec.levelno < logging.ERROR or rec.name.startswith("sentinelx.runtime") or getattr(self._tl, "busy", False):
            return
        self._tl.busy = True
        try:
            kind = rec.exc_info[0].__name__ if rec.exc_info and rec.exc_info[0] else "LoggedError"
            stack = "".join(traceback.format_exception(*rec.exc_info)) if rec.exc_info else ""
            runtime.capture_error(kind, rec.getMessage(), rec.name, stack)
        finally:
            self._tl.busy = False


def setup_logging() -> None:
    h = logging.StreamHandler(sys.stdout)
    h.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [h, ErrorCaptureHandler()]
    root.setLevel(logging.INFO)


def bootstrap_admin() -> None:
    s = get_settings()
    cx.actor.set("system:bootstrap")
    with models.session_scope() as db:
        if db.scalar(select(models.User).limit(1)):
            return
        pw = s.admin_password
        if not pw:
            if s.is_prod:
                raise RuntimeError("SENTINELX_ADMIN_PASSWORD is required on first production start")
            pw = secrets.token_urlsafe(16)
            print(
                f"\n[GhostHunter] First-run admin created. username={s.admin_username} password={pw}  (shown once; set SENTINELX_ADMIN_PASSWORD to choose your own)\n",
                flush=True,
            )
        db.add(models.User(username=s.admin_username, password_hash=hash_password(pw), role="admin"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()
    setup_logging()
    if s.is_prod and (not s.secret_key or not s.fernet_keys):
        raise RuntimeError("Production requires SENTINELX_SECRET_KEY and SENTINELX_FERNET_KEYS")
    if s.database_url.startswith("sqlite:///./"):
        Path(s.database_url.replace("sqlite:///./", "")).parent.mkdir(parents=True, exist_ok=True)
    models.init_engine()
    bootstrap_admin()
    try:
        with models.session_scope() as db:
            meta = db.scalar(select(models.ModelMeta).where(models.ModelMeta.active).order_by(models.ModelMeta.id.desc()))
            if meta:
                ml.activate(ml.load(meta.path))
    except Exception as e:  # noqa: BLE001 - model load failure must not stop the platform; rules keep working
        logging.getLogger("sentinelx.ml").error("ML model load failed: %s", e, exc_info=True)
    manager.start()
    runtime.start_workers()
    yield
    runtime.stop_workers()
    manager.stop()


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(
        title="GhostHunter",
        version="1.0.0",
        lifespan=lifespan,
        docs_url=None if s.is_prod else "/docs",
        redoc_url=None,
        openapi_url=None if s.is_prod else "/openapi.json",
    )
    if s.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=[o.strip() for o in s.cors_origins.split(",")],
            allow_methods=["GET", "POST", "PATCH"],
            allow_headers=["Authorization", "Content-Type", "X-API-Key"],
        )

    @app.middleware("http")
    async def mw(request: Request, call_next):
        t = time.perf_counter()
        rid = request.headers.get("X-Request-ID", "")
        rid = rid if _ID.match(rid) else uuid.uuid4().hex
        tid = request.headers.get("X-Trace-ID", "")
        cx.request_id.set(rid)
        cx.trace_id.set(tid if _ID.match(tid) else rid)
        cx.actor.set(None)
        auth = request.headers.get("Authorization", "")
        tok = decode_token(auth[7:]) if auth.startswith("Bearer ") else None
        cx.actor.set(tok["sub"] if tok else ("collector:" + request.headers["X-API-Key"][:10] if "X-API-Key" in request.headers else None))
        path = request.url.path
        if control.writes_blocked(request.method, path):
            pipeline.app_event("api", "write_blocked", "MEDIUM", f"{request.method} {path} blocked by containment", path, ghost="app")
            return JSONResponse({"detail": "Writes suspended by security containment"}, status_code=503, headers={"Retry-After": "300", "X-Request-ID": rid})
        try:
            resp = await call_next(request)
        except Exception as e:  # noqa: BLE001
            runtime.capture_error(type(e).__name__, str(e), f"{request.method} {request.url.path}", traceback.format_exc())
            resp = JSONResponse({"detail": "Internal server error"}, status_code=500)
        dt = time.perf_counter() - t
        if request.url.path.startswith("/api"):
            runtime.stats.api_ms.append(dt * 1000)
            if dt > 2.0:
                runtime.capture_error("SlowResponse", f"{request.method} {request.url.path} took {dt:.2f}s", request.url.path, severity="warning")
        resp.headers["X-Request-ID"] = rid
        code = resp.status_code
        if path.startswith("/api") and (request.method not in ("GET", "HEAD") or code >= 400 or dt > 1.0):
            kind = "request_5xx" if code >= 500 else ("request_4xx" if code >= 400 else "request")
            pipeline.app_event(
                "api",
                kind,
                "MEDIUM" if code >= 500 else ("LOW" if code >= 400 else "INFO"),
                f"{request.method} {path} -> {code} ({dt * 1000:.0f} ms)",
                path,
                {"status": code, "ms": round(dt * 1000)},
                ghost="app" if code in (401, 403) or code >= 500 else None,
            )
        REQS.labels(request.method, str(resp.status_code)).inc()
        LAT.observe(dt)
        resp.headers.update(
            {
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store" if request.url.path.startswith("/api") else "no-cache",
                "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'",
                "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
            }
        )
        if s.is_prod:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    @app.exception_handler(RequestValidationError)
    async def val(_: Request, exc: RequestValidationError):
        return JSONResponse({"detail": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]}, status_code=422)

    @app.exception_handler(StarletteHTTPException)
    async def http_exc(_: Request, exc: StarletteHTTPException):
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))

    @app.get("/health")
    def health():
        return {"status": "ok"}  # liveness

    @app.get("/ready")
    def ready():
        try:
            with models.session_scope() as db:
                db.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            return JSONResponse({"status": "database unavailable"}, status_code=503)
        ok = runtime.worker_alive()
        return JSONResponse({"status": "ready" if ok else "worker down"}, status_code=200 if ok else 503)

    @app.get("/metrics")
    def metrics():  # restrict at the reverse proxy (see deployment/nginx.conf)
        QDEPTH.set(runtime.ingest_q.qsize())
        INGESTED.set(runtime.stats.processed)
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    app.include_router(routes.r)
    app.include_router(routes_agents.r)
    app.include_router(routes_agents.internal)
    app.include_router(routes.ws_router)
    app.mount("/static", StaticFiles(directory=FRONTEND / "static"), name="static")

    @app.get("/", include_in_schema=False)
    def landing():
        return FileResponse(FRONTEND / "landing.html")

    @app.get("/app", include_in_schema=False)
    def index():
        return FileResponse(FRONTEND / "index.html")

    return app


app = create_app()
