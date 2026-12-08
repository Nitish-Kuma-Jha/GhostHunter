"""Independent alert delivery: webhook(s) + SMTP + always-on local JSONL outbox. Retry, confirmation (2xx), escalation."""

import hashlib
import hmac
import json
import smtplib
import threading
import time
import urllib.request
import uuid
from email.message import EmailMessage

MAX_ATTEMPTS = 5


class Alerts:
    def __init__(self, store, cfg: dict):
        self.s, self.cfg = store, cfg
        self.stop = threading.Event()
        self.last_loop_error = ""

    def create(self, seq: int, ev: dict) -> str:
        aid = uuid.uuid4().hex
        title = f"[{ev['severity']}] {ev['etype']} from {ev['source']} ({ev.get('resource') or '-'})"
        self.s.q("INSERT INTO alerts(id,event_seq,severity,title,ts) VALUES(?,?,?,?,?)", (aid, seq, ev["severity"], title, ev["recv_ts"]))
        targets = [("file", self.cfg["outbox_file"])]
        if ev["etype"] != "alert_delivery_failed":  # avoid alert loops
            targets += [("webhook", u) for u in self.cfg["webhooks"]] + [("email", e) for e in self.cfg["emails"] if self.cfg.get("smtp_host")]
        for ch, tg in targets:
            self.s.q("INSERT INTO deliveries(alert_id,channel,target) VALUES(?,?,?)", (aid, ch, tg))
        return aid

    def _send(self, d, alert, escalation=False):
        body = json.dumps(
            {
                "alert_id": alert["id"],
                "severity": alert["severity"],
                "title": alert["title"],
                "event_seq": alert["event_seq"],
                "ts": alert["ts"],
                "escalation": escalation,
            }
        )
        if d["channel"] == "file":
            with open(d["target"], "a") as f:
                f.write(body + "\n")
            return "sent"
        if d["channel"] == "webhook":
            if not d["target"].startswith(("http://", "https://")):
                raise RuntimeError("webhook must be http(s)")
            sig = hmac.new(self.cfg["alert_secret"].encode(), body.encode(), hashlib.sha256).hexdigest()
            req = urllib.request.Request(d["target"], data=body.encode(), headers={"Content-Type": "application/json", "X-Ghost-Signature": sig})  # noqa: S310 - admin-configured URL  # nosec B310
            with urllib.request.urlopen(req, timeout=8) as r:  # noqa: S310  # nosec B310
                if 200 <= r.status < 300:
                    return "confirmed"
                raise RuntimeError(f"HTTP {r.status}")
        if d["channel"] == "email":
            m = EmailMessage()
            m["Subject"], m["From"], m["To"] = alert["title"], self.cfg["smtp_from"], d["target"]
            m.set_content(body)
            with smtplib.SMTP(self.cfg["smtp_host"], self.cfg["smtp_port"], timeout=10) as sm:
                if self.cfg.get("smtp_user"):
                    sm.starttls()
                    sm.login(self.cfg["smtp_user"], self.cfg["smtp_pass"])
                sm.send_message(m)
            return "sent"
        raise RuntimeError("unknown channel")

    def deliver_due(self) -> int:
        n = 0
        for d in self.s.q("SELECT * FROM deliveries WHERE status IN ('pending','retry') AND next_try<=? LIMIT 50", (time.time(),)):
            alert = self.s.q("SELECT * FROM alerts WHERE id=?", (d["alert_id"],))[0]
            try:
                st = self._send(dict(d), dict(alert), bool(d["escalated"]))
                self.s.q("UPDATE deliveries SET status=?, attempts=attempts+1, last_error=NULL WHERE id=?", (st, d["id"]))
                n += 1
            except Exception as ex:  # noqa: BLE001 - delivery errors are tracked, never fatal
                att = d["attempts"] + 1
                if att >= MAX_ATTEMPTS:
                    self.s.q("UPDATE deliveries SET status='failed', attempts=?, last_error=? WHERE id=?", (att, str(ex)[:200], d["id"]))
                    self._escalate(d, alert, str(ex))
                else:
                    self.s.q(
                        "UPDATE deliveries SET status='retry', attempts=?, next_try=?, last_error=? WHERE id=?",
                        (att, time.time() + min(300, 2**att * self.cfg["retry_base"]), str(ex)[:200], d["id"]),
                    )
        return n

    def _escalate(self, d, alert, err: str) -> None:
        if d["escalated"]:
            return
        for u in self.cfg["escalation"]:
            self.s.q("INSERT INTO deliveries(alert_id,channel,target,escalated) VALUES(?,?,?,1)", (d["alert_id"], "webhook", u))
        self.s.own(
            "alert_delivery_failed",
            "CRITICAL",
            {
                "alert_id": alert["id"],
                "channel": d["channel"],
                "target_host": d["target"].split("/")[2] if "//" in d["target"] else d["target"],
                "error": err[:120],
                "escalated_to": len(self.cfg["escalation"]),
            },
        )

    def loop(self) -> None:
        while not self.stop.wait(1.0):
            try:
                self.deliver_due()
            except Exception as ex:  # noqa: BLE001
                self.last_loop_error = str(ex)[:200]  # surfaced via watchdog/own events
