"""Server-side parsing of raw log lines into normalised events (never trusts agent-side parsing)."""

import csv
import io
import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Any

from ..core.security import sanitize_line

SOURCE_TYPES = ["linux_syslog", "linux_auth", "nginx_access", "nginx_error", "apache_access", "apache_error", "application", "windows_event", "json", "csv"]
SEV = ["debug", "info", "warning", "error", "critical"]

_ACCESS = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r"(?P<status>\d{3}) (?P<bytes>\d+|-)"
)
_SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?")
_SSH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)(?: port (?P<port>\d+))?")
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
_SYSLOG = re.compile(
    r"^(?:(?P<ts>[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d)|(?P<iso>\d{4}-\d\d-\d\dT\S+))\s+(?P<host>\S+)\s+(?P<proc>[^:\[\s]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
_LEVEL = re.compile(r"\b(DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|CRIT(?:ICAL)?|ALERT|EMERG|FATAL|PANIC)\b", re.I)
_LVMAP = {
    "debug": "debug",
    "info": "info",
    "notice": "info",
    "warn": "warning",
    "warning": "warning",
    "err": "error",
    "error": "error",
    "crit": "critical",
    "critical": "critical",
    "alert": "critical",
    "emerg": "critical",
    "fatal": "critical",
    "panic": "critical",
}
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CRASH = re.compile(r"segfault|core dumped|out of memory|oom-killer|traceback \(most recent|panic:|unhandled exception|fatal error|killed process", re.I)
WIN_IDS = {
    4625: ("error", "Failed logon"),
    4624: ("info", "Successful logon"),
    4672: ("info", "Special privileges assigned"),
    4720: ("warning", "User account created"),
    1102: ("critical", "Audit log cleared"),
    7034: ("error", "Service crashed"),
    41: ("critical", "Unexpected system reboot"),
}


def _level(text: str, default: str = "info") -> str:
    m = _LEVEL.search(text)
    if not m:
        return default
    w = m.group(1).lower()
    return _LVMAP.get(w) or _LVMAP.get(w[:4]) or default


def _ts(s: str | None, fallback: datetime | None = None) -> datetime:
    fallback = fallback or datetime.now(UTC)
    if not s:
        return fallback
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y/%m/%d %H:%M:%S"):
        try:
            d = datetime.strptime(s, fmt)
            return d if d.tzinfo else d.replace(tzinfo=UTC)
        except ValueError:
            pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=UTC)
    except ValueError:
        pass
    try:  # classic syslog "Jan  2 03:04:05" (no year)
        d = datetime.strptime(s, "%b %d %H:%M:%S").replace(year=fallback.year, tzinfo=UTC)
        return d if d <= fallback else d.replace(year=fallback.year - 1)
    except ValueError:
        return fallback


def _ip(v: Any) -> str | None:
    """Return a validated IPv4/IPv6 address found in v, else None."""
    if not v:
        return None
    m = _IP.search(str(v))
    if m:
        try:
            return str(ipaddress.ip_address(m.group(0)))
        except ValueError:
            pass
    tok = str(v).strip().strip("[]")
    try:
        return str(ipaddress.ip_address(tok)) if ":" in tok else None
    except ValueError:
        return None


def parse(source_type: str, raw: str | None, ts: datetime | None, data: dict | None, header: list[str] | None = None) -> dict:
    """Returns dict(ts, severity, message, src_ip, user, status_code, fields). Unknown formats degrade to plain app logs."""
    data = data or {}
    out: dict[str, Any] = {"ts": ts, "severity": "info", "src_ip": None, "user": None, "status_code": None, "fields": {}}
    line = raw if raw is not None else json.dumps(data, default=str)
    st = source_type
    if st in ("json", "windows_event") or (raw is None and data):
        try:
            d = data or json.loads(line)
            if not isinstance(d, dict):
                raise ValueError
        except ValueError:
            d, st = {}, "application"
        else:
            return _from_dict(d, st, out)
    if st == "csv":
        row = next(csv.reader(io.StringIO(line)), [])
        d = dict(zip(header, row, strict=False)) if header else {"message": ",".join(row)}
        return _from_dict(d, "csv", out)
    if st in ("nginx_access", "apache_access"):
        m = _ACCESS.match(line)
        if m:
            code = int(m["status"])
            out.update(
                ts=_ts(m["ts"]),
                src_ip=m["ip"],
                user=None if m["user"] == "-" else m["user"][:128],
                status_code=code,
                severity="error" if code >= 500 else "warning" if code >= 400 else "info",
                fields={"method": m["method"], "path": m["path"][:512], "bytes": 0 if m["bytes"] == "-" else int(m["bytes"])},
            )
            out["message"] = sanitize_line(line)
            return out
    if st in ("linux_auth", "linux_syslog"):
        m = _SYSLOG.match(line)
        body = m["msg"] if m else line
        out["ts"] = _ts((m["ts"] or m["iso"]) if m else None)
        if m:
            out["fields"]["host"], out["fields"]["proc"] = m["host"], m["proc"]
        for rx, sev, ok in ((_SSH_FAIL, "warning", False), (_SSH_OK, "info", True), (_SSH_INVALID, "warning", False)):
            s = rx.search(body)
            if s:
                out.update(severity=sev, src_ip=s["ip"], user=s["user"][:128])
                out["fields"].update(auth="success" if ok else "failure", port=int(s.groupdict().get("port") or "0") or None)
                break
        else:
            out["severity"] = _level(body, "info")
            out["src_ip"] = _ip(body)
        out["message"] = sanitize_line(line)
    else:  # *_error, application, fallback
        out["severity"] = _level(line, "error" if st.endswith("_error") else "info")
        mt = re.match(r"^(\d{4}[-/]\d\d[-/]\d\d[ T]\d\d:\d\d:\d\d)", line)
        out["ts"] = _ts(mt.group(1).replace("/", "-") if mt else None)
        out["src_ip"] = _ip(cm.group(1)) if (cm := re.search(r"client:? (\S+?)[,\s]", line)) else _ip(line)
        out["message"] = sanitize_line(line)
    if _CRASH.search(line):
        out["severity"] = "critical"
        out["fields"]["crash"] = True
    if ts:
        out["ts"] = ts
    return out


def _from_dict(d: dict, st: str, out: dict) -> dict:
    eid = d.get("EventID") or d.get("event_id")
    if st == "windows_event" or eid:
        try:
            sev, label = WIN_IDS.get(int(str(eid)), (None, None)) if eid is not None else (None, None)
        except (TypeError, ValueError):
            sev, label = None, None
        if sev:
            out["severity"] = sev
            out["fields"]["event_label"] = label
            if int(str(eid)) == 4625:
                out["fields"]["auth"] = "failure"
            elif int(str(eid)) == 4624:
                out["fields"]["auth"] = "success"
        out["fields"]["event_id"] = eid if isinstance(eid, int | str) else None
    lv = str(d.get("level") or d.get("severity") or d.get("Level") or "").lower()
    if lv in _LVMAP:
        out["severity"] = _LVMAP[lv]
    out["ts"] = _ts(str(d.get("timestamp") or d.get("time") or d.get("TimeCreated") or "") or None)
    out["src_ip"] = _ip(d.get("src_ip") or d.get("ip") or d.get("IpAddress") or d.get("client"))
    u = d.get("user") or d.get("TargetUserName") or d.get("username")
    out["user"] = str(u)[:128] if u else None
    sc = d.get("status") or d.get("status_code")
    out["status_code"] = int(str(sc)) if str(sc).isdigit() else None
    for k in ("dst_ip", "dst_port", "src_port", "protocol", "bytes", "duration", "path", "service", "auth"):
        if k in d and isinstance(d[k], str | int | float):
            out["fields"][k] = d[k] if not isinstance(d[k], str) else sanitize_line(d[k], 512)
    msg = d.get("message") or d.get("msg") or out["fields"].get("event_label") or json.dumps(d, default=str)
    out["message"] = sanitize_line(str(msg))
    if _CRASH.search(out["message"]):
        out["severity"], out["fields"]["crash"] = "critical", True
    if out["status_code"] and out["severity"] == "info":
        out["severity"] = "error" if out["status_code"] >= 500 else "warning" if out["status_code"] >= 400 else "info"
    return out
