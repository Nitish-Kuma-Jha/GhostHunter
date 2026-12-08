# Test report (sandbox, Python 3.12)
| Check | Result |
|---|---|
| App tests (`cd backend && pytest`): original suite + agents + integration | **48 passed** (28 original + 18 agents/containment/landing + 2 Ghost integration) |
| Ghost tests (`cd ghost && GHOST_NO_AUTOAPP=1 pytest tests`) | 9 tests: HMAC auth/replay, idempotency, hash-chain tamper/delete/forged-checkpoint detection, sequence gap/regression, silent-source events + recovery, webhook retry/confirmation, escalation, containment approval, production config refusal |
| App↔Ghost integration (real HTTP, separate server) | events arrive, secrets masked, Ghost outage → buffered + status *unavailable*, recovery without gaps, chain verifies, local evidence deletion creates detectable gap |
| `scripts/e2e_check.py` (3 real processes: app, Ghost, webhook receiver) | 17/17: out-of-band privilege change → agent finding → signed delivery → independent alert → auto revoke sessions → freeze → restore refused without approval → restore with approval → chain verifies → Ghost outage shown as unavailable |
| Browser-simulation sweep (jsdom + real three.js with stub renderer) | all 11 views render with live data; drill-downs, trace/timeline/report drawers, reconcile action; no console errors |
| ruff / mypy / bandit | clean / clean (strict typing relaxed for `app.agents.*` and `routes_agents`) / 0 medium-high |
| Alembic 0001→0002 up/down (SQLite) | OK; audit-log triggers created |
| **Not verified** | Docker builds, PostgreSQL (CDC/inventory/privilege queries are written for it but untested), nginx mTLS, SMTP delivery, real GPU/browser rendering, load/throughput, pen-test, Windows runtime |
## Bugs found and fixed while testing (this phase)
false-positive drift window between commit and tracking (now waits for in-flight commits + re-confirms); leaked tracking state across restarts; planted DB rows being absorbed into tracked state by later ORM updates; collector-isolation check not applied; audit-tamper detection baseline; landing page missing; test-isolation of module state.
