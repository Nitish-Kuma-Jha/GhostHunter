import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "ghost"))
os.environ.update(
    SENTINELX_ENV="test",
    SENTINELX_DATABASE_URL="sqlite:////tmp/sx_test_default.db",
    SENTINELX_ADMIN_PASSWORD="Adm1n-Test-Pass!",
    SENTINELX_MODELS_DIR="/tmp/sx_models",
    SENTINELX_INGEST_RATE_PER_MIN="100000",
)
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.config import get_settings  # noqa: E402

get_settings.cache_clear()
from app.main import create_app  # noqa: E402
from app.services import runtime  # noqa: E402


@pytest.fixture()
def client(tmp_path):
    os.environ["SENTINELX_DATABASE_URL"] = f"sqlite:///{tmp_path}/t.db"
    os.environ["SENTINELX_CONTROL_STATE"] = str(tmp_path / "control.json")
    get_settings.cache_clear()
    from app.agents import control

    control.reset_for_tests()
    with TestClient(create_app()) as c:
        runtime.detector.reset()
        from app.api import deps, routes

        deps.limiter.h.clear()
        routes._fails.clear()
        runtime.stats.processed = runtime.stats.failed = runtime.stats.rejected = 0
        runtime.stats.api_ms.clear()
        from app.ml import engine as ml

        ml.activate(None)
        yield c


def drain():
    runtime.ingest_q.join()


@pytest.fixture()
def admin(client):
    t = client.post("/api/v1/auth/login", data={"username": "admin", "password": "Adm1n-Test-Pass!"}).json()["access_token"]
    return {"Authorization": f"Bearer {t}"}


@pytest.fixture()
def server(client, admin):
    import uuid

    r = client.post("/api/v1/servers", json={"name": "srv-" + uuid.uuid4().hex[:6], "hostname": "h1", "ip": "10.0.0.5"}, headers=admin)
    assert r.status_code == 201, r.text
    d = r.json()
    return {"id": d["id"], "key": {"X-API-Key": d["api_key"]}}
