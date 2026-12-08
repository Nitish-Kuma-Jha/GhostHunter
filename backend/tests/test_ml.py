import numpy as np
import pytest

from app.ml import engine as ml
from app.services.detector import Detector, severity
from datetime import UTC, datetime, timedelta


def _ev(t, ip, **kw):
    f = kw.pop("fields", {})
    return {"ts": t, "severity": "info", "message": "m", "src_ip": ip, "user": kw.get("user"), "status_code": kw.get("status_code"), "fields": f}


def test_port_scan_and_exfil_and_offhours():
    d = Detector()
    t0 = datetime(2026, 1, 1, 12, tzinfo=UTC)
    out = []
    for i in range(20):
        out += d.process("s", _ev(t0 + timedelta(seconds=i), "1.1.1.1", fields={"dst_port": 1000 + i}))[0]
    assert any(f["category"] == "port_scan" for f in out)
    f, _ = d.process("s", _ev(t0, "2.2.2.2", fields={"bytes": 90_000_000}))
    assert f[0]["category"] == "potential_exfiltration" and "Could be legitimate" in f[0]["explanation"]
    f, _ = d.process("s", _ev(datetime(2026, 1, 1, 3, tzinfo=UTC), "3.3.3.3", fields={"auth": "success"}))
    assert f[0]["category"] == "unusual_access_time" and f[0]["severity"] == "low"


def test_cooldown_dedup_and_correlation():
    d = Detector()
    t0 = datetime(2026, 1, 1, 12, tzinfo=UTC)
    out = []
    for i in range(30):
        out += d.process("s", _ev(t0 + timedelta(seconds=i), "9.9.9.9", fields={"auth": "failure"}, user=f"u{i % 3}"))[0]
    assert len([f for f in out if f["category"] == "brute_force"]) == 1  # cooldown
    out = []
    for i in range(30):
        out += d.process("s", _ev(t0 + timedelta(seconds=40 + i), "9.9.9.9", status_code=404, fields={"path": f"/x{i}"}))[0]
    ws = [f for f in out if f["category"] == "web_scanning"]
    assert ws and "Correlated" in ws[0]["explanation"] and ws[0]["method"] == "hybrid"


def test_severity_bounds():
    assert [severity(x) for x in (10, 40, 65, 90)] == ["low", "medium", "high", "critical"]


def test_train_score_persist(tmp_path, monkeypatch):
    from app.core.config import get_settings

    monkeypatch.setattr(get_settings(), "models_dir", str(tmp_path))
    rng = np.random.default_rng(1)
    rows = [
        {
            "req_count": int(rng.poisson(5)) + 1,
            "fail_count": 0,
            "err4xx": int(rng.poisson(0.3)),
            "err5xx": 0,
            "distinct_paths": 3,
            "distinct_ports": 0,
            "bytes_total": int(rng.integers(500, 5000)),
            "distinct_users": 1,
        }
        for _ in range(400)
    ]
    with pytest.raises(ValueError):
        ml.train(rows[:10])
    m, metrics, imp = ml.train(rows)
    assert abs(sum(imp.values()) - 1) < 0.01 and metrics["n_samples"] == 400
    normal = m.score(rows[0])
    odd = m.score({**rows[0], "req_count": 900, "fail_count": 400, "err4xx": 500, "distinct_paths": 300, "bytes_total": 9e8})
    assert odd[0] > normal[0] and odd[1] is True
    p = ml.save(m)
    assert ml.load(p).score(rows[0]) == normal
    with pytest.raises(ValueError):
        ml.load("/etc/passwd")


def test_supervised_requires_both_classes():
    with pytest.raises(ValueError):
        ml.train_supervised([{"req_count": 1}] * 40, [1] * 40)


def test_benchmark_labeled_csv():
    from pathlib import Path

    r = ml.benchmark_labeled_csv(str(Path(__file__).parents[2] / "data/sample_security_logs.csv"))
    assert r["rows"] == 1000 and 0 <= r["precision"] <= 1 and r["recall"] > 0.5


def test_demo_seed_end_to_end(client, admin):
    import time
    from .conftest import drain

    assert client.post("/api/v1/demo/seed", headers=admin).status_code == 202
    for _ in range(300):
        time.sleep(0.5)
        if ml.current() is not None:
            break
    drain()
    ov = client.get("/api/v1/overview", headers=admin).json()
    assert ov["total_events"] > 2000 and ov["servers_online"] == 4
    cats = client.get("/api/v1/analytics/ml", headers=admin).json()
    assert {"brute_force", "web_scanning"} <= set(cats["categories"]) and cats["model"] is not None
    topo = client.get("/api/v1/topology", headers=admin).json()
    assert len(topo["servers"]) == 4 and topo["links"]
