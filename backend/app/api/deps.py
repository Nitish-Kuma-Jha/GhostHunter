"""Auth dependencies, rate limiting, audit helper, pagination, Pydantic schemas."""

import threading
import time
from collections import defaultdict, deque
from datetime import datetime
from typing import Literal

from fastapi import Depends, Header, HTTPException, Query, Request
from fastapi.security import OAuth2PasswordBearer
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..core.security import ROLES, decode_token, hash_api_key
from ..models import AuditLog, Server, User, get_db
from ..services.parsers import SOURCE_TYPES

oauth2 = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)


class RateLimiter:
    def __init__(self) -> None:
        self.h: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str, limit: int, per: float = 60.0) -> bool:
        t = time.monotonic()
        with self.lock:
            dq = self.h[key]
            while dq and t - dq[0] > per:
                dq.popleft()
            if len(dq) >= limit:
                return False
            dq.append(t)
            if len(self.h) > 20000:
                self.h = defaultdict(deque, {k: v for k, v in self.h.items() if v and t - v[-1] <= per})
            return True


limiter = RateLimiter()


def client_ip(req: Request) -> str:
    return req.client.host if req.client else "unknown"


def user_from_token(tok: str | None, db: Session) -> User:
    p = decode_token(tok) if tok else None
    u = db.scalar(select(User).where(User.username == p["sub"])) if p else None
    if not u or not u.active:
        raise HTTPException(401, "Invalid or expired credentials", headers={"WWW-Authenticate": "Bearer"})
    return u


def current_user(tok: str | None = Depends(oauth2), db: Session = Depends(get_db)) -> User:
    return user_from_token(tok, db)


def require(role: str):
    def dep(u: User = Depends(current_user)) -> User:
        if ROLES[u.role] < ROLES[role]:
            raise HTTPException(403, f"Requires role '{role}' or higher")
        return u

    return dep


def server_from_key(req: Request, x_api_key: str | None = Header(default=None), db: Session = Depends(get_db)) -> Server:
    if not x_api_key:
        raise HTTPException(401, "Missing X-API-Key")
    srv = db.scalar(select(Server).where(Server.key_hash == hash_api_key(x_api_key)))
    if not srv:
        limiter.allow("badkey:" + client_ip(req), 20)
        raise HTTPException(401, "Invalid API key")
    from ..agents import control
    from ..core.config import get_settings

    if control.state["ingest_isolated"] or srv.id in control.state["isolated_collectors"] or srv.name in control.state["isolated_collectors"]:
        raise HTTPException(503, "Collector/ingest isolated by security containment", headers={"Retry-After": "300"})
    if not limiter.allow("ingest:" + srv.id, get_settings().ingest_rate_per_min):
        raise HTTPException(429, "Rate limit exceeded", headers={"Retry-After": "10"})
    return srv


def audit(db: Session, actor: str, action: str, target: str = "", req: Request | None = None, **detail) -> None:
    db.add(AuditLog(actor=actor, action=action, target=target[:255], ip=client_ip(req) if req else "", detail=detail))


class PageParams:
    def __init__(self, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=200)):
        self.page, self.size = page, size


def paginate(db: Session, q, p: PageParams, conv=lambda x: x) -> dict:
    total = db.scalar(select(func.count()).select_from(q.order_by(None).subquery())) or 0
    rows = db.scalars(q.limit(p.size).offset((p.page - 1) * p.size)).all()
    return {"items": [conv(r) for r in rows], "total": total, "page": p.page, "size": p.size}


def row(o, *skip: str) -> dict:
    return {c.name: getattr(o, c.name) for c in o.__table__.columns if c.name not in skip}


# ---- schemas ----
class LogEntry(BaseModel):
    raw: str | None = Field(default=None, max_length=8192)
    timestamp: datetime | None = None
    fields: dict | None = None

    @field_validator("fields")
    @classmethod
    def small(cls, v):
        if v is not None and len(str(v)) > 8192:
            raise ValueError("fields too large")
        return v


class LogBatch(BaseModel):
    source_type: Literal[tuple(SOURCE_TYPES)]  # type: ignore[valid-type]
    header: list[str] | None = Field(default=None, max_length=100)
    entries: list[LogEntry] = Field(min_length=1)


class Heartbeat(BaseModel):
    cpu: float | None = Field(default=None, ge=0, le=100)
    mem: float | None = Field(default=None, ge=0, le=100)
    disk: float | None = Field(default=None, ge=0, le=100)
    net_bytes: float | None = Field(default=None, ge=0)
    uptime: float | None = Field(default=None, ge=0)
    lines_sent: int = Field(default=0, ge=0)


class ServerIn(BaseModel):
    name: str = Field(min_length=1, max_length=100, pattern=r"^[\w .-]+$")
    hostname: str = Field(min_length=1, max_length=255)
    ip: str = Field(default="", max_length=64)
    os: Literal["linux", "windows", "other"] = "linux"


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[\w.-]+$")
    password: str = Field(min_length=12, max_length=128)
    role: Literal["viewer", "analyst", "admin"] = "viewer"


class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    assignee: str | None = None
    event_ids: list[str] = []


class IncidentPatch(BaseModel):
    status: Literal["open", "investigating", "resolved"] | None = None
    assignee: str | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None


class NoteIn(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


class EventPatch(BaseModel):
    status: Literal["open", "investigating", "resolved", "false_positive"]


class TextIn(BaseModel):
    text: str = Field(min_length=1, max_length=100000)
