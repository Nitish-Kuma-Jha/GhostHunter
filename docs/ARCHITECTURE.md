# Architecture
```
collector/agent ──HTTPS X-API-Key──▶ POST /logs/ingest ─▶ validate, rate-limit ─▶ bounded queue (503+Retry-After when full)
                                                                                      │
                                         ingest worker thread: parse (server-side) → sanitise/redact → store LogEvent
                                                  → Detector (rules + ML score + risk + correlation) → SecurityEvent/Alert/MLPrediction
                                                  → Hub ──WebSocket──▶ dashboard      watchdog thread: offline detection, retention
```
- **Parsing is server-side** (`services/parsers.py`), so agents cannot inject pre-labelled events. Control characters/newlines are neutralised and secrets redacted *before storage*.
- **Detector** (`services/detector.py`): 60 s sliding windows per (server, IP) in event time. Rules: brute force, port scan, web scanning (4xx), traffic spike, large transfer, off-hours login, crash signatures, 5xx spike, repeated errors, audit-log clearing. ML: IsolationForest over 8 behaviour features (`ml/engine.py`), trained from stored windows (≥200), versioned `.joblib` + `model_meta`, permutation importance. Risk = rule base + magnitude + ML bonus + correlation bonus (same IP, ≥2 categories in 10 min). Findings carry confidence/evidence/steps and are labelled indicators, not confirmed attacks. Cooldown + alert dedup keys limit noise.
- **Error intelligence** (`services/runtime.capture_error`): exceptions from middleware, worker, and any `logging.error` are fingerprinted, counted, redacted, and alertable (ack/resolve; resolved errors reopen on recurrence). It captures *runtime errors*; it does not find latent code defects.
- **DB**: SQLAlchemy 2; SQLite for dev/tests, PostgreSQL in compose. Alembic migration `0001`. Indexed (server,ts), (severity,ts), src_ip. Roles are a column (viewer/analyst/admin), not a separate table.
- **Frontend**: static HTML/CSS/JS + vendored Three.js r128 (CSP `default-src 'self'`). 3D scene nodes = registered servers; external nodes = real suspicious source IPs from the last 24 h; links = real security events; moving particles are decorative flow indicators.

## Known limitations / not implemented
- Single-process: hub, detector windows and rate limiters are in memory → run **one** uvicorn worker. Redis is only health-checked; Redis pub/sub fan-out for multi-worker is future work.
- **Kafka/Spark and OpenTelemetry are not implemented** (future integrations). Prometheus `/metrics` is basic.
- No GeoIP data → no global map. No native Windows Event Log reader (accepts JSON events with `EventID` via any shipper).
- No CSRF tokens needed (bearer auth, no cookies). JWT is stored in `sessionStorage`; use strict CSP/TLS.
- Detector thresholds are static defaults (`detector.TH`), not auto-tuned.
