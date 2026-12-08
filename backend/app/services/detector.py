"""Hybrid detection: rule-based + ML anomaly score + risk scoring + correlation + alert prioritisation.

Findings are *indicators with evidence and confidence*, never confirmed attacks.
Windows use event time (not wall clock) so replayed/delayed logs behave consistently.
"""

import re
import threading
from collections import defaultdict, deque

from ..core.config import get_settings
from ..ml import engine as ml

WIN = 60.0
COOLDOWN = 60.0
CORR_WIN = 600.0
ML_EVERY = 10.0
TH = {
    "brute_force": 5,
    "port_scan": 15,
    "web_scanning": 20,
    "traffic_spike": 200,
    "exfil_bytes": 50_000_000,
    "exfil_window": 200_000_000,
    "err5xx": 10,
    "repeat": 10,
}
BASE = {
    "brute_force": 55,
    "port_scan": 55,
    "web_scanning": 45,
    "traffic_spike": 45,
    "potential_exfiltration": 60,
    "unusual_access_time": 30,
    "application_crash": 60,
    "ml_anomaly": 40,
    "server_error_spike": 55,
    "repeated_error": 40,
    "audit_tampering": 80,
}
STEPS = {
    "brute_force": [
        "Check auth logs for the source IP and targeted accounts",
        "Block or rate-limit the IP at the firewall/fail2ban",
        "Verify no login succeeded afterwards from this IP",
        "Enforce MFA / reset targeted credentials if needed",
    ],
    "port_scan": ["Review firewall logs for the source IP", "Confirm whether the IP belongs to an authorised scanner", "Block if unauthorised"],
    "web_scanning": [
        "Inspect requested paths for probing patterns (admin panels, .env, wp-login)",
        "Add WAF/rate-limit rules",
        "Check for any 2xx responses to sensitive paths",
    ],
    "traffic_spike": ["Compare with normal baseline and deployments/campaigns", "Check origin for bot/DoS patterns", "Enable rate-limiting if abusive"],
    "potential_exfiltration": [
        "Identify what resource/user produced the large transfer",
        "Confirm whether the transfer is business-expected",
        "Review access logs for the account/IP",
    ],
    "unusual_access_time": ["Confirm with the account owner that the login was legitimate", "Review the session's actions"],
    "application_crash": ["Collect the stack trace/core dump", "Check recent deployments and resource pressure", "Restart the service and monitor"],
    "ml_anomaly": [
        "Review the feature evidence shown",
        "Compare source IP behaviour with its history",
        "Mark as false positive if benign so the review is recorded",
    ],
    "server_error_spike": ["Check service health and recent deployments", "Inspect error logs for the failing endpoint/dependency"],
    "repeated_error": ["Locate the root cause of the repeating message", "Check dependency availability"],
    "audit_tampering": ["Treat as potential compromise: isolate host", "Preserve remaining logs", "Review privileged accounts"],
}
EXPL = {
    "brute_force": "{n} failed authentication events from this IP in {w:.0f}s ({u} distinct accounts).",
    "port_scan": "{n} distinct destination ports contacted by this IP in {w:.0f}s.",
    "web_scanning": "{n} HTTP 4xx responses across {u} distinct paths for this IP in {w:.0f}s.",
    "traffic_spike": "{n} requests from this IP in {w:.0f}s, above the threshold of {t}.",
    "potential_exfiltration": "Large outbound transfer of {n:,} bytes observed (single response or windowed total). Could be legitimate.",
    "unusual_access_time": "Successful login at {n:02d}:00, within configured off-hours.",
    "application_crash": "Crash/fatal signature (segfault/OOM/panic/traceback) in a server log.",
    "server_error_spike": "{n} HTTP 5xx responses from this server in {w:.0f}s.",
    "repeated_error": "The same error message repeated {n} times in {w:.0f}s.",
    "audit_tampering": "Windows audit log cleared (event 1102).",
}
_NUM = re.compile(r"\d+")
SECURITY_CATS = {"brute_force", "port_scan", "web_scanning", "traffic_spike", "potential_exfiltration", "unusual_access_time", "ml_anomaly", "audit_tampering"}


def severity(risk: float) -> str:
    return "critical" if risk >= 85 else "high" if risk >= 65 else "medium" if risk >= 40 else "low"


class Detector:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.win: dict[tuple, deque] = defaultdict(deque)  # (server, ip) -> (t, fail, status, path, port, bytes, user)
        self.srv5xx: dict[str, deque] = defaultdict(deque)
        self.rep: dict[tuple, deque] = defaultdict(deque)
        self.cool: dict[tuple, float] = {}
        self.cats: dict[str, deque] = defaultdict(deque)  # ip -> (t, category)
        self.last_ml: dict[tuple, float] = {}

    def reset(self) -> None:
        with self.lock:
            for d in (self.win, self.srv5xx, self.rep, self.cool, self.cats, self.last_ml):
                d.clear()

    @staticmethod
    def _prune(dq: deque, t: float, span: float = WIN) -> None:
        while dq and t - dq[0][0] > span:
            dq.popleft()

    def features(self, dq: deque) -> dict:
        return {
            "req_count": len(dq),
            "fail_count": sum(e[1] for e in dq),
            "err4xx": sum(1 for e in dq if 400 <= (e[2] or 0) < 500),
            "err5xx": sum(1 for e in dq if (e[2] or 0) >= 500),
            "distinct_paths": len({e[3] for e in dq if e[3]}),
            "distinct_ports": len({e[4] for e in dq if e[4]}),
            "bytes_total": sum(e[5] for e in dq),
            "distinct_users": len({e[6] for e in dq if e[6]}),
        }

    def process(self, server_id: str, ev: dict) -> tuple[list[dict], list[dict]]:
        """Returns (findings, ml_predictions)."""
        with self.lock:
            return self._process(server_id, ev)

    def _process(self, sid: str, ev: dict) -> tuple[list[dict], list[dict]]:
        t = ev["ts"].timestamp()
        f = ev["fields"]
        ip = ev.get("src_ip")
        raw: list[tuple[str, float, float, dict]] = []  # category, magnitude, threshold, explanation kwargs
        preds: list[dict] = []
        failed = f.get("auth") == "failure" or (ev.get("status_code") == 401)
        nbytes = int(f.get("bytes") or 0) if str(f.get("bytes", 0)).isdigit() else 0
        port = f.get("dst_port")
        port = int(port) if str(port).isdigit() else None
        feats: dict | None = None
        if ip:
            dq = self.win[(sid, ip)]
            dq.append((t, 1 if failed else 0, ev.get("status_code"), f.get("path"), port, nbytes, ev.get("user")))
            self._prune(dq, t)
            fe = self.features(dq)
            feats = fe
            users_failed = len({e[6] for e in dq if e[1] and e[6]})
            if fe["fail_count"] >= TH["brute_force"]:
                raw.append(("brute_force", fe["fail_count"], TH["brute_force"], dict(n=fe["fail_count"], w=WIN, u=users_failed)))
            if fe["distinct_ports"] >= TH["port_scan"]:
                raw.append(("port_scan", fe["distinct_ports"], TH["port_scan"], dict(n=fe["distinct_ports"], w=WIN)))
            if fe["err4xx"] >= TH["web_scanning"] and fe["distinct_paths"] >= 10:
                raw.append(("web_scanning", fe["err4xx"], TH["web_scanning"], dict(n=fe["err4xx"], u=fe["distinct_paths"], w=WIN)))
            if fe["req_count"] >= TH["traffic_spike"]:
                raw.append(("traffic_spike", fe["req_count"], TH["traffic_spike"], dict(n=fe["req_count"], w=WIN, t=TH["traffic_spike"])))
            if nbytes >= TH["exfil_bytes"] or fe["bytes_total"] >= TH["exfil_window"]:
                raw.append(("potential_exfiltration", max(nbytes, fe["bytes_total"]), TH["exfil_bytes"], dict(n=max(nbytes, fe["bytes_total"]))))
            if f.get("auth") == "success":
                lo, hi = (int(x) for x in get_settings().off_hours.split("-"))
                if lo <= ev["ts"].hour <= hi:
                    raw.append(("unusual_access_time", 1, 1, dict(n=ev["ts"].hour)))
        if f.get("crash"):
            raw.append(("application_crash", 1, 1, {}))
        if f.get("event_id") in (1102, "1102"):
            raw.append(("audit_tampering", 1, 1, {}))
        if (ev.get("status_code") or 0) >= 500:
            d5 = self.srv5xx[sid]
            d5.append((t,))
            self._prune(d5, t)
            if len(d5) >= TH["err5xx"]:
                raw.append(("server_error_spike", len(d5), TH["err5xx"], dict(n=len(d5), w=WIN)))
        if ev["severity"] in ("error", "critical"):
            key = (sid, _NUM.sub("#", ev["message"])[:120])
            dr = self.rep[key]
            dr.append((t,))
            self._prune(dr, t)
            if len(dr) >= TH["repeat"]:
                raw.append(("repeated_error", len(dr), TH["repeat"], dict(n=len(dr), w=WIN)))
        # ML scoring (throttled per key) -- only when a trained model exists
        model = ml.current()
        ml_score, ml_anom = 0.0, False
        if model and ip and feats and t - self.last_ml.get((sid, ip), -1e9) >= ML_EVERY:
            self.last_ml[(sid, ip)] = t
            try:
                ml_score, ml_anom = model.score(feats)
                preds.append({"server_id": sid, "src_ip": ip, "features": feats, "score": ml_score, "is_anomaly": ml_anom, "model_version": model.version})
            except Exception:  # noqa: BLE001 - must not break ingestion; surfaced via error monitor
                import logging

                logging.getLogger("sentinelx.ml").exception("ML prediction failed")
        elif not model and ip and feats and t - self.last_ml.get((sid, ip), -1e9) >= ML_EVERY:
            self.last_ml[(sid, ip)] = t  # collect feature windows for first training even before a model exists
            preds.append({"server_id": sid, "src_ip": ip, "features": feats, "score": 0.0, "is_anomaly": False, "model_version": "none"})
        if ml_anom and ml_score >= 0.55 and not any(c in SECURITY_CATS for c, *_ in raw):
            raw.append(("ml_anomaly", 1, 1, {}))

        out = []
        for cat, mag, th, kw in raw:
            ck = (sid, ip, cat)
            if t - self.cool.get(ck, -1e9) < COOLDOWN:
                continue
            self.cool[ck] = t
            risk = BASE[cat] + min(25.0, max(0.0, (mag / th - 1) * 10))
            method, conf = "rule", 0.75 if cat in ("brute_force", "application_crash", "audit_tampering") else 0.55
            expl = EXPL.get(cat, "")
            if cat == "ml_anomaly":
                method, conf, risk = "ml", round(ml_score, 2), BASE[cat] + 40 * ml_score
                expl = f"Behaviour of this IP deviates from the learned baseline (anomaly score {ml_score:.2f}, model {model.version if model else '-'}). Unconfirmed."
            else:
                expl = expl.format(**kw) if expl else cat
                if ml_anom:
                    method, risk, conf = "hybrid", risk + 15 * ml_score, min(0.95, conf + 0.15)
                    expl += f" ML also flags this IP's behaviour as anomalous (score {ml_score:.2f})."
            if ip and cat in SECURITY_CATS:
                dq = self.cats[ip]
                self._prune(dq, t, CORR_WIN)
                distinct = {c for _, c in dq if c != cat}
                dq.append((t, cat))
                if distinct:
                    risk += 15
                    method = "hybrid" if method == "rule" else method
                    expl += f" Correlated with other activity from the same IP: {', '.join(sorted(distinct))}."
            risk = round(min(100.0, risk), 1)
            out.append(
                {
                    "category": cat,
                    "risk": risk,
                    "severity": severity(risk),
                    "confidence": round(conf, 2),
                    "method": method,
                    "explanation": expl,
                    "steps": STEPS.get(cat, []),
                    "src_ip": ip,
                    "security": cat in SECURITY_CATS,
                    "evidence": {"magnitude": mag, "threshold": th, "features": feats or {}, "ml_score": ml_score},
                }
            )
        if len(self.cool) > 50000:  # bound memory
            self.cool = {k: v for k, v in self.cool.items() if t - v < COOLDOWN}
        if len(self.win) > 50000:
            self.win = defaultdict(deque, {k: v for k, v in self.win.items() if v and t - v[-1][0] < WIN})
        return out, preds
