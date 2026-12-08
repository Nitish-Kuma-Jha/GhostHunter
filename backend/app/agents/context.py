"""Per-request / per-job correlation context (request, trace, actor, job execution)."""

from contextvars import ContextVar

request_id: ContextVar[str | None] = ContextVar("request_id", default=None)
trace_id: ContextVar[str | None] = ContextVar("trace_id", default=None)
actor: ContextVar[str | None] = ContextVar("actor", default=None)
job_exec_id: ContextVar[str | None] = ContextVar("job_exec_id", default=None)
