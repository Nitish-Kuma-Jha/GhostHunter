# Agents, Log Intelligence and the Ghost Event Informer

## Components
| Component | Where it runs | Identity / credential | Purpose |
|---|---|---|---|
| Database Intelligence Agent (`db-agent`) | thread inside the app | own Ghost secret | inventory + baseline, change tracking, 30-min reconciliation |
| Backend Security Agent (`backend-agent`) | thread inside the app | own Ghost secret | job/delayed-task audit, lifecycle, dependency/config change |
| Unified Intelligence Agent (`unified-agent`) | thread inside the app | own Ghost secret | cross-layer correlation, agent/pipeline supervision, timeline, report |
| **Ghost Event Informer** | **separate process/host** (`ghost/`) | own tokens, DB, alert channel, checkpoint key | append-only hash-chained evidence, watchdog, independent alerts, containment commands |

Agents are in-process threads with separate **logical** identities (their own signing secret, source name and event sequence). They are not separate OS accounts; the true security boundary is the Ghost service.

## Data flow
`app/agents → pipeline queue → writer thread → app DB (+ghost_outbox) → sender thread → HMAC-signed POST → Ghost /v1/ingest → hash-chained ledger → alerts/policies → signed command → app /internal/control`
Ghost down ⇒ events stay `pending` in `ghost_outbox` (gap-free per-source sequence) and are delivered idempotently on recovery. Deleting un-sent rows creates a sequence gap that Ghost flags.

## Database agent
- **Inventory/baseline** at first start: engine, version, size, tables, columns/types, indexes, FKs, unique/check constraints, row counts, sizes (PostgreSQL / SQLite with dbstat), triggers, privileges (PostgreSQL), audit configuration (`log_statement`, `pgaudit`). Structure hash is the verified baseline; **no row data is copied** (security tables are tracked by per-row hashes only).
- **Change tracking:** ORM change-data-capture on commit (`users, servers, incidents, model_meta, scheduled_*, settings`) with actor, request ID and job-execution ID; bulk update/delete detection (≥20 HIGH, ≥100 CRITICAL), privilege-change detection.
- **Reconciliation every 30 min** (admin-configurable 5–1440 min, stored in DB, due-ness computed from persisted `last_run`, so restarts neither skip nor duplicate runs; an overdue run executes at the next loop pass). It reflects the schema (no full-table scans of volume tables; COUNT + small-table row hashes), detects schema/trigger/privilege drift, out-of-band row changes, audit-log deletion, unusual growth and unexpected shrink. Drift is re-confirmed after in-flight commits settle to avoid false positives.
- `audit_logs` is append-only at the DB level (triggers). Removing a trigger is itself detected (CRITICAL `schema_change`).

## Backend agent
Registered-job catalogue, execution log (start/finish/result), unregistered job execution blocked + reported, service start/stop, **unclean shutdown** detection, dependency (`pip` set hash) and configuration change detection. **Delayed tasks:** allow-listed handlers only, HMAC-signed at creation; a row inserted/edited with raw SQL fails verification, is never executed and raises CRITICAL `forged_scheduled_task`. Execution time, late/delayed execution, results and resulting DB modifications (via job-execution ID) are retained indefinitely. No system can foresee unknown vulnerabilities; this preserves evidence and flags anomalies when they occur.

## Log modules
- **Module A — Backend & DB** (`/ops/*`): DB changes, backend/API/auth/job events, inventory, jobs & tasks. Searchable/filterable with event IDs, severities (INFO…CRITICAL), timestamps, source.
- **Module B — Unified** (`/unified/*`): frontend (JS errors/API errors via `/telemetry/frontend`), API, auth, backend, database, jobs, agents. Request/trace IDs (`X-Request-ID`, `X-Trace-ID`) are propagated and stored on DB changes. Admin-only, audited trace lookup across layers.

## Ghost Event Informer
Ingestion: per-source HMAC-SHA256 over `timestamp.sha256(body)`, 5-min replay window, idempotent by `event_id`, size limits, masking of secrets/e-mails. Storage: SQLite WAL, `events` and `checkpoints` guarded by `RAISE(ABORT)` triggers; each record `hash = SHA256(prev_hash ‖ canonical(event))`; HMAC-signed checkpoints; `verify` detects altered, deleted, truncated or reordered events and forged checkpoints. Watchdog: source silent or never seen ⇒ `observability_failure` (explicitly *not* proof of health), sequence gap/regression, clock skew, periodic checkpoint/verify. Alerts: webhook(s), SMTP, always-on local JSONL; retries with backoff, 2xx confirmation, escalation channel, `alert_delivery_failed` event. Containment (`/v1/containment`, admin token): `freeze_writes, revoke_sessions, isolate_collector, isolate_ingest` and approval-gated restores (`approved_by` required); every request/result is a chained event. Auto-policy (`GHOST_AUTO_CONTAIN=1`) only for CRITICAL + *verified* events. Containment is applied by the app **only** for HMAC-signed, fresh, single-use commands (`SENTINELX_CONTROL_SECRET`, shared only with Ghost); the app has no code path to lift a freeze. Admin console at Ghost `/admin`. AI output never executes actions.

## Acceptance matrix (honest)
| # | Criterion | Status |
|---|---|---|
| 1 | Landing page before login | ✅ `/` (app at `/app`), tested |
| 2 | Existing auth/authz works | ✅ original 28 tests pass |
| 3 | Overview uses real telemetry | ✅ `/security/overview`; missing telemetry shows unavailable/unknown |
| 4 | Two independent log modules | ✅ |
| 5 | Initial inventory + verified baseline | ✅ |
| 6 | Incremental tracking + 30-min reconcile | ✅ (ORM CDC + reconcile; see limits) |
| 7 | Runtime errors, scheduled/delayed tasks recorded | ✅ |
| 8 | Unified agent correlates layers | ✅ |
| 9–10 | Ghost independent; collectors for app/db/infra | ⚠️ Code runs as separate process (verified with separate processes). **Independence of host, credentials, network and storage exists only when YOU deploy it separately** (`ghost/docker-compose.yml`). Infrastructure/OS-level collectors (auditd, Windows events, pgaudit shipping) are **not implemented**; only app-level and DB-state telemetry. |
| 11 | Tamper-evident, protected from app-level modification | ✅ hash chain + triggers; ⚠️ an attacker with root on the Ghost host can rewrite everything—use WORM/object-lock storage and off-host checkpoint copies (not implemented) |
| 12 | Logging/collector failures alert independently | ✅ |
| 13 | Critical incidents notify admins | ✅ webhook/email/file (needs your endpoints) |
| 14–17 | Scoped isolation, safe write suspension, unaffected parts stay up, all actions recorded | ✅ for freeze/revoke/collector/ingest isolation inside the app. ❌ Network/host isolation (firewall, container quarantine) is **not implemented**. |
| 18–19 | Survives restarts; evidence available | ✅ persisted outbox/state; Ghost evidence off-box |
| 20 | Automated tests | ✅ see TEST_REPORT.md |

## Known limitations
- ORM CDC cannot see writes made outside the app; reconciliation detects *state drift* (not the actor). Statement-level DB auditing needs pgaudit/DB-native logging (documented, not shipped). Rows created and deleted between two reconciliations are evidenced only by Ghost copies.
- No trusted external timestamping (RFC 3161); Ghost uses its own clock and reports source clock skew. No mutual-TLS code in the services themselves: mTLS is configured at the reverse proxy (`ghost/nginx.ghost.conf`, untested here). No MFA implementation (use your IdP/proxy). No multi-collector redundancy for Ghost (single instance; run a second instance + shared sink as future work). SQLite for Ghost; for stronger retention use PostgreSQL with restricted roles + WORM backups.
- Single app worker process (in-memory hub); in-process agents die with the app (Ghost's watchdog then reports them silent).
