"""Ghost Event Informer evidence store: append-only, hash-chained, HMAC-signed checkpoints. Stdlib only (no dependency on the app)."""

import hashlib
import hmac
import json
import re
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime

SEVS = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
GENESIS = "0" * 64
_SENS = re.compile(r"(?i)(pass(word)?|secret|token|authorization|api[_-]?key|cookie|private)")
_EMAIL = re.compile(r"\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
SCHEMA = """
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT UNIQUE NOT NULL, source TEXT NOT NULL, src_seq INTEGER,
 ts TEXT NOT NULL, recv_ts TEXT NOT NULL, severity TEXT NOT NULL, etype TEXT NOT NULL, component TEXT, correlation_id TEXT, resource TEXT,
 verification TEXT, evidence_ref TEXT, payload TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_ev_src ON events(source, src_seq);
CREATE INDEX IF NOT EXISTS ix_ev_sev ON events(severity, seq);
CREATE TABLE IF NOT EXISTS checkpoints(id INTEGER PRIMARY KEY AUTOINCREMENT, up_to_seq INTEGER NOT NULL, head_hash TEXT NOT NULL, ts TEXT NOT NULL, sig TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append-only evidence'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append-only evidence'); END;
CREATE TRIGGER IF NOT EXISTS cp_no_update BEFORE UPDATE ON checkpoints BEGIN SELECT RAISE(ABORT,'append-only evidence'); END;
CREATE TRIGGER IF NOT EXISTS cp_no_delete BEFORE DELETE ON checkpoints BEGIN SELECT RAISE(ABORT,'append-only evidence'); END;
CREATE TABLE IF NOT EXISTS sources(name TEXT PRIMARY KEY, last_src_seq INTEGER DEFAULT 0, last_seen REAL, state TEXT DEFAULT 'never_seen');
CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, event_seq INTEGER, severity TEXT, title TEXT, ts TEXT, status TEXT DEFAULT 'new', acked_by TEXT);
CREATE TABLE IF NOT EXISTS deliveries(id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id TEXT, channel TEXT, target TEXT, status TEXT DEFAULT 'pending',
 attempts INTEGER DEFAULT 0, next_try REAL DEFAULT 0, last_error TEXT, escalated INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
"""


def mask(o):
    if isinstance(o, dict):
        return {str(k): "[MASKED]" if _SENS.search(str(k)) else mask(v) for k, v in list(o.items())[:100]}
    if isinstance(o, list):
        return [mask(v) for v in o[:100]]
    if isinstance(o, str):
        return _EMAIL.sub("[EMAIL]", o)[:2000]
    return o


def canon(d: dict) -> str:
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


class Store:
    def __init__(self, path: str, checkpoint_key: str):
        self.key = checkpoint_key.encode()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        self.on_event = lambda seq, ev: None  # hook for alerting / policies

    def q(self, sql: str, args: tuple = ()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def kv_get(self, k: str, default=None):
        r = self.q("SELECT v FROM kv WHERE k=?", (k,))
        return r[0]["v"] if r else default

    def kv_set(self, k: str, v: str) -> None:
        self.q("INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

    # ---------------- append-only chain ----------------
    def append(self, source: str, e: dict) -> tuple[int, str, bool]:
        """Returns (seq, hash, is_new). Idempotent by event_id."""
        with self.lock:
            ex = self.db.execute("SELECT seq,hash FROM events WHERE event_id=?", (e["event_id"],)).fetchone()
            if ex:
                return ex["seq"], ex["hash"], False
            last = self.db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else GENESIS
            sev = e.get("severity") if e.get("severity") in SEVS else "INFO"
            core = {
                "event_id": e["event_id"],
                "source": source,
                "src_seq": e.get("src_seq"),
                "ts": str(e.get("ts") or now_iso()),
                "recv_ts": now_iso(),
                "severity": sev,
                "etype": str(e["etype"])[:64],
                "component": str(e.get("component") or source)[:64],
                "correlation_id": str(e.get("correlation_id") or "")[:64],
                "resource": str(e.get("resource") or "")[:255],
                "verification": str(e.get("verification") or "unverified")[:32],
                "evidence_ref": str(e.get("evidence_ref") or "")[:255],
                "payload": mask(e.get("payload") or {}),
            }
            h = hashlib.sha256((prev + canon(core)).encode()).hexdigest()
            cur = self.db.execute(
                "INSERT INTO events(event_id,source,src_seq,ts,recv_ts,severity,etype,component,correlation_id,resource,verification,evidence_ref,payload,prev_hash,hash)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    core["event_id"],
                    source,
                    core["src_seq"],
                    core["ts"],
                    core["recv_ts"],
                    sev,
                    core["etype"],
                    core["component"],
                    core["correlation_id"],
                    core["resource"],
                    core["verification"],
                    core["evidence_ref"],
                    canon(core["payload"]),
                    prev,
                    h,
                ),
            )
            seq = cur.lastrowid
        self.on_event(seq, {**core, "seq": seq})
        return seq, h, True

    def own(self, etype: str, severity: str, payload: dict, source: str = "ghost", resource: str = "", verification: str = "verified") -> int:
        """Event generated by the Informer itself."""
        return self.append(
            source, {"event_id": uuid.uuid4().hex, "etype": etype, "severity": severity, "payload": payload, "resource": resource, "verification": verification}
        )[0]

    def ingest(self, source: str, e: dict) -> str:
        """Validate + append a source event with sequence tracking. Returns 'accepted' or 'duplicate'."""
        if not isinstance(e, dict) or not e.get("event_id") or not e.get("etype") or len(str(e["event_id"])) > 64:
            raise ValueError("event_id and etype are required")
        with self.lock:
            st = self.db.execute("SELECT last_src_seq FROM sources WHERE name=?", (source,)).fetchone()
            last = st["last_src_seq"] if st else 0
            n = e.get("src_seq")
            exists = self.db.execute("SELECT 1 FROM events WHERE event_id=?", (e["event_id"],)).fetchone()
            if exists:
                return "duplicate"
            if isinstance(n, int):
                if n > last + 1:
                    self.own(
                        "sequence_gap",
                        "HIGH",
                        {"source": source, "expected": last + 1, "received": n, "note": "events missing: possible suppression, loss, or collector restart"},
                        resource=source,
                    )
                elif n <= last:
                    self.own(
                        "sequence_regression",
                        "HIGH",
                        {"source": source, "last_seq": last, "received": n, "note": "replayed or reset sequence"},
                        resource=source,
                    )
                self.db.execute(
                    "INSERT INTO sources(name,last_src_seq,last_seen,state) VALUES(?,?,?,'healthy') ON CONFLICT(name) DO UPDATE SET last_src_seq=MAX(last_src_seq,excluded.last_src_seq)",
                    (source, n, time.time()),
                )
            self.touch(source)
            try:
                skew = abs((datetime.now(UTC) - datetime.fromisoformat(str(e.get("ts")).replace("Z", "+00:00"))).total_seconds())
            except (ValueError, TypeError):
                skew = 0
            if skew > 300 and time.time() - float(self.kv_get(f"skew:{source}", "0")) > 3600:
                self.kv_set(f"skew:{source}", str(time.time()))
                self.own("clock_skew", "MEDIUM", {"source": source, "skew_seconds": round(skew)}, resource=source)
            return "accepted" if self.append(source, e)[2] else "duplicate"

    def touch(self, source: str) -> str | None:
        """Mark a source as seen; returns previous state (to detect recovery)."""
        with self.lock:
            r = self.db.execute("SELECT state FROM sources WHERE name=?", (source,)).fetchone()
            prev = r["state"] if r else None
            self.db.execute(
                "INSERT INTO sources(name,last_seen,state) VALUES(?,?,'healthy') ON CONFLICT(name) DO UPDATE SET last_seen=excluded.last_seen, state='healthy'",
                (source, time.time()),
            )
        if prev in ("silent", "never_seen"):
            self.own("source_recovered" if prev == "silent" else "source_first_contact", "INFO", {"source": source, "previous_state": prev}, resource=source)
        return prev

    # ---------------- checkpoints & verification ----------------
    def sign(self, seq: int, h: str, ts: str) -> str:
        return hmac.new(self.key, f"{seq}|{h}|{ts}".encode(), hashlib.sha256).hexdigest()

    def checkpoint(self) -> dict | None:
        with self.lock:
            head = self.db.execute("SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            cp = self.db.execute("SELECT up_to_seq FROM checkpoints ORDER BY id DESC LIMIT 1").fetchone()
            if not head or (cp and cp["up_to_seq"] == head["seq"]):
                return None
            ts = now_iso()
            sig = self.sign(head["seq"], head["hash"], ts)
            self.db.execute("INSERT INTO checkpoints(up_to_seq,head_hash,ts,sig) VALUES(?,?,?,?)", (head["seq"], head["hash"], ts, sig))
            return {"up_to_seq": head["seq"], "head_hash": head["hash"], "ts": ts, "sig": sig}

    def verify(self) -> dict:
        problems: list[str] = []
        with self.lock:
            rows = self.db.execute("SELECT * FROM events ORDER BY seq").fetchall()
            cps = self.db.execute("SELECT * FROM checkpoints ORDER BY id").fetchall()
        prev, expect, hashes = GENESIS, None, {}
        for r in rows:
            if expect is not None and r["seq"] != expect:
                problems.append(f"missing events between seq {expect - 1} and {r['seq']}")
            expect = r["seq"] + 1
            if r["prev_hash"] != prev:
                problems.append(f"chain break at seq {r['seq']}")
            core = {
                "event_id": r["event_id"],
                "source": r["source"],
                "src_seq": r["src_seq"],
                "ts": r["ts"],
                "recv_ts": r["recv_ts"],
                "severity": r["severity"],
                "etype": r["etype"],
                "component": r["component"],
                "correlation_id": r["correlation_id"],
                "resource": r["resource"],
                "verification": r["verification"],
                "evidence_ref": r["evidence_ref"],
                "payload": json.loads(r["payload"] or "{}"),
            }
            if hashlib.sha256((r["prev_hash"] + canon(core)).encode()).hexdigest() != r["hash"]:
                problems.append(f"content altered at seq {r['seq']}")
            prev = r["hash"]
            hashes[r["seq"]] = r["hash"]
        for c in cps:
            if not hmac.compare_digest(c["sig"], self.sign(c["up_to_seq"], c["head_hash"], c["ts"])):
                problems.append(f"checkpoint {c['id']} signature invalid")
            elif hashes.get(c["up_to_seq"]) != c["head_hash"]:
                problems.append(f"checkpoint {c['id']} does not match event {c['up_to_seq']} (history rewritten or truncated)")
        if cps and rows and rows[-1]["seq"] < cps[-1]["up_to_seq"]:
            problems.append("events truncated after last checkpoint")
        res = {"ok": not problems, "events": len(rows), "checkpoints": len(cps), "problems": problems[:20], "head_hash": prev, "verified_at": now_iso()}
        self.kv_set("last_verify", json.dumps(res))
        return res
