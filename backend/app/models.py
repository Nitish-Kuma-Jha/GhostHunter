"""SQLAlchemy 2.0 models + engine/session management."""

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, TypeDecorator, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker
from sqlalchemy.pool import StaticPool

from .core.config import get_settings
from .core.security import decrypt_text, encrypt_text


def now() -> datetime:
    return datetime.now(UTC)


def uid() -> str:
    return uuid.uuid4().hex


class UTCDateTime(TypeDecorator):
    """Always store/return timezone-aware UTC (SQLite drops tzinfo)."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return value.astimezone(UTC).replace(tzinfo=None) if value is not None else None

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=UTC) if value is not None else None


class EncryptedText(TypeDecorator):
    """Field-level encryption at rest (Fernet / MultiFernet key rotation)."""

    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return encrypt_text(value) if value is not None else None

    def process_result_value(self, value, dialect):
        return decrypt_text(value) if value is not None else None


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")  # viewer|analyst|admin
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class Server(Base):
    __tablename__ = "servers"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    hostname: Mapped[str] = mapped_column(String(255))
    ip: Mapped[str] = mapped_column(String(64), default="")
    os: Mapped[str] = mapped_column(String(32), default="linux")
    key_prefix: Mapped[str] = mapped_column(String(16))
    key_hash: Mapped[str] = mapped_column(String(64), index=True)  # only a hash of the API key is stored
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|online|offline
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class LogEvent(Base):
    __tablename__ = "log_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    source: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(10))  # debug|info|warning|error|critical
    message: Mapped[str] = mapped_column(Text)  # sanitised + redacted
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fields: Mapped[dict] = mapped_column(JSON, default=dict)
    __table_args__ = (Index("ix_log_server_ts", "server_id", "ts"), Index("ix_log_sev_ts", "severity", "ts"), Index("ix_log_srcip", "src_ip"))


class SecurityEvent(Base):
    __tablename__ = "security_events"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)
    server_id: Mapped[str | None] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"), nullable=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    dst: Mapped[str | None] = mapped_column(String(255), nullable=True)
    category: Mapped[str] = mapped_column(String(48), index=True)
    severity: Mapped[str] = mapped_column(String(10))
    risk: Mapped[float] = mapped_column(Float)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    method: Mapped[str] = mapped_column(String(24))  # rule|ml|hybrid|correlation
    explanation: Mapped[str] = mapped_column(Text)
    steps: Mapped[list] = mapped_column(JSON, default=list)
    evidence: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="open")  # open|investigating|resolved|false_positive
    incident_id: Mapped[str | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)


class MLPrediction(Base):
    __tablename__ = "ml_predictions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)
    server_id: Mapped[str] = mapped_column(String(32))
    src_ip: Mapped[str] = mapped_column(String(64))
    features: Mapped[dict] = mapped_column(JSON)
    score: Mapped[float] = mapped_column(Float)
    is_anomaly: Mapped[bool] = mapped_column(Boolean)
    model_version: Mapped[str] = mapped_column(String(32))


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    kind: Mapped[str] = mapped_column(String(32))  # threat|server|system
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(16), default="new")  # new|acknowledged|resolved
    dedup_key: Mapped[str] = mapped_column(String(255), index=True)
    count: Mapped[int] = mapped_column(Integer, default=1)
    server_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    event_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(16), default="open")  # open|investigating|resolved
    assignee: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now, onupdate=now)
    notes: Mapped[list["IncidentNote"]] = relationship(cascade="all, delete-orphan", order_by="IncidentNote.ts")


class IncidentNote(Base):
    __tablename__ = "incident_notes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    author: Mapped[str] = mapped_column(String(64))
    text: Mapped[str] = mapped_column(EncryptedText)  # encrypted at rest
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class AppError(Base):
    __tablename__ = "app_errors"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    fingerprint: Mapped[str] = mapped_column(String(40), unique=True)
    kind: Mapped[str] = mapped_column(String(64))  # exception class / category
    message: Mapped[str] = mapped_column(Text)
    where: Mapped[str] = mapped_column(String(255), default="")
    stack: Mapped[str] = mapped_column(Text, default="")  # redacted
    severity: Mapped[str] = mapped_column(String(10), default="error")
    count: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(16), default="new")  # new|acknowledged|resolved
    first_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    last_seen: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class ModelMeta(Base):
    __tablename__ = "model_meta"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version: Mapped[str] = mapped_column(String(32), unique=True)
    algorithm: Mapped[str] = mapped_column(String(48))
    trained_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    n_samples: Mapped[int] = mapped_column(Integer)
    metrics: Mapped[dict] = mapped_column(JSON, default=dict)
    importance: Mapped[dict] = mapped_column(JSON, default=dict)
    path: Mapped[str] = mapped_column(String(255))
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class CollectorHealth(Base):
    __tablename__ = "collector_health"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    server_id: Mapped[str] = mapped_column(ForeignKey("servers.id", ondelete="CASCADE"))
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    cpu: Mapped[float | None] = mapped_column(Float, nullable=True)
    mem: Mapped[float | None] = mapped_column(Float, nullable=True)
    disk: Mapped[float | None] = mapped_column(Float, nullable=True)
    net_bytes: Mapped[float | None] = mapped_column(Float, nullable=True)
    uptime: Mapped[float | None] = mapped_column(Float, nullable=True)
    lines_sent: Mapped[int] = mapped_column(Integer, default=0)
    __table_args__ = (Index("ix_ch_server_ts", "server_id", "ts"),)


class DbBaseline(Base):
    __tablename__ = "db_baselines"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    engine: Mapped[str] = mapped_column(String(32))
    version: Mapped[str] = mapped_column(String(255))
    structure_hash: Mapped[str] = mapped_column(String(64))
    inventory: Mapped[dict] = mapped_column(JSON)
    accepted_by: Mapped[str] = mapped_column(String(64))


class DbChangeEvent(Base):
    __tablename__ = "db_change_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(32), unique=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)
    table_name: Mapped[str] = mapped_column(String(64))
    op: Mapped[str] = mapped_column(String(16))  # insert|update|delete
    pk: Mapped[str] = mapped_column(String(64))
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    trace_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    job_exec_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    source: Mapped[str] = mapped_column(String(16), default="cdc")
    verification: Mapped[str] = mapped_column(String(16), default="committed")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    __table_args__ = (Index("ix_dbc_table_ts", "table_name", "ts"),)


class DbTableState(Base):
    __tablename__ = "db_table_state"
    table_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    row_count: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)  # integrity tables: {pk: {"h": rowhash, ...}}  (hashes only, no raw data)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class AppEvent(Base):
    __tablename__ = "app_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(32), unique=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    component: Mapped[str] = mapped_column(String(16))  # frontend|api|auth|backend|database|job|agent|control|infra
    event_type: Mapped[str] = mapped_column(String(48))
    severity: Mapped[str] = mapped_column(String(10), default="INFO")  # INFO|LOW|MEDIUM|HIGH|CRITICAL
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    trace_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    txn_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    actor: Mapped[str | None] = mapped_column(String(64), nullable=True)
    resource: Mapped[str] = mapped_column(String(255), default="")
    message: Mapped[str] = mapped_column(Text, default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    __table_args__ = (Index("ix_ae_comp_ts", "component", "ts"), Index("ix_ae_ts", "ts"))


class ScheduledJob(Base):
    __tablename__ = "scheduled_jobs"
    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(24))
    schedule: Mapped[str] = mapped_column(String(64))
    config_hash: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(64), default="system")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class JobExecution(Base):
    __tablename__ = "job_executions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    job_name: Mapped[str] = mapped_column(String(64), index=True)
    started: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    finished: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="running")
    registered: Mapped[bool] = mapped_column(Boolean, default=True)
    result: Mapped[dict] = mapped_column(JSON, default=dict)


class ScheduledTask(Base):
    __tablename__ = "scheduled_tasks"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=uid)
    handler: Mapped[str] = mapped_column(String(64))
    params: Mapped[dict] = mapped_column(JSON, default=dict)
    run_at: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    created_by: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    signature: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|done|failed|rejected
    executed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    exec_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    result: Mapped[dict] = mapped_column(JSON, default=dict)


class AgentState(Base):
    __tablename__ = "agent_state"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    status: Mapped[str] = mapped_column(String(16), default="unknown")
    last_heartbeat: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_run: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255))


class GhostOutbox(Base):
    __tablename__ = "ghost_outbox"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(32))
    seq: Mapped[int] = mapped_column(Integer)
    event_id: Mapped[str] = mapped_column(String(32), unique=True)
    payload: Mapped[dict] = mapped_column(JSON)
    state: Mapped[str] = mapped_column(String(10), default="pending", index=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    created: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(200), nullable=True)
    __table_args__ = (Index("ix_gho_src_seq", "source", "seq", unique=True),)


_engine = None
_Session: sessionmaker | None = None


def init_engine(url: str | None = None):
    global _engine, _Session
    url = url or get_settings().database_url
    kw: dict = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kw = {"connect_args": {"check_same_thread": False, "timeout": 30}}
        if ":memory:" in url or url.endswith("sqlite://"):
            kw["poolclass"] = StaticPool
    _engine = create_engine(url, **kw)
    if url.startswith("sqlite") and "memory" not in url and not url.endswith("sqlite://"):
        from sqlalchemy import event as _ev

        @_ev.listens_for(_engine, "connect")
        def _pragmas(dbapi, _rec):  # WAL: readers don't block the writer threads (pipeline, workers, API)
            dbapi.execute("PRAGMA journal_mode=WAL")
            dbapi.execute("PRAGMA busy_timeout=30000")

    _Session = sessionmaker(_engine, expire_on_commit=False)
    Base.metadata.create_all(_engine)  # dev convenience; production uses `alembic upgrade head`
    install_guards(_engine)
    return _engine


def install_guards(engine) -> None:
    """audit_logs is append-only at the database level (blocks UPDATE/DELETE even for raw SQL by the app's DB user).
    Whoever owns the DB can drop triggers: removal is detected by the DB agent (schema hash) and the independent Ghost copy remains."""
    from sqlalchemy import text

    with engine.begin() as c:
        if engine.dialect.name == "sqlite":
            for op in ("UPDATE", "DELETE"):
                c.execute(
                    text(
                        f"CREATE TRIGGER IF NOT EXISTS audit_no_{op.lower()} BEFORE {op} ON audit_logs BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END"
                    )
                )
        elif engine.dialect.name == "postgresql":
            c.execute(
                text(
                    "CREATE OR REPLACE FUNCTION sx_audit_guard() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'audit_logs is append-only'; END; $$ LANGUAGE plpgsql"
                )
            )
            c.execute(text("DROP TRIGGER IF EXISTS audit_guard ON audit_logs"))
            c.execute(text("CREATE TRIGGER audit_guard BEFORE UPDATE OR DELETE ON audit_logs FOR EACH ROW EXECUTE FUNCTION sx_audit_guard()"))


def get_engine():
    return _engine


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transaction boundary: commit on success, rollback on any error."""
    assert _Session is not None, "init_engine() not called"
    s = _Session()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def get_db() -> Iterator[Session]:
    with session_scope() as s:
        yield s
