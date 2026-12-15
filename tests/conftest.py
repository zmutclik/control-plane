import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "server"), str(ROOT / "agent")]

# Harus di-set sebelum app di-import (engine dibuat saat import)
os.environ["CP_DATABASE_URL"] = "sqlite:///" + str(Path(os.environ.get("TMPDIR", "/tmp")) / f"cp-test-{os.getpid()}.db")
os.environ["CP_ADMIN_PASSWORD"] = "secret"
os.environ["CP_OPERATOR_PASSWORD"] = "secret-op"
os.environ["CP_ENROLL_TOKEN"] = "enroll-123"
os.environ["CP_SECRET_KEY"] = "kunci"
os.environ["CP_PIHOLE_DOMAINS"] = "rs.local, rsud.id, rsud.go.id"
os.environ["CP_DNS_SYNC_INTERVAL"] = "3600"
os.environ["CP_TRAEFIK_RELEASE_CHECK"] = "false"  # tes tidak menghubungi GitHub

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import auth  # noqa: E402
from app.db import Base, engine, SessionLocal  # noqa: E402
from app.dns import sync as dns_sync  # noqa: E402
from app.main import app  # noqa: E402

ADMIN = ("admin", "secret")


@pytest.fixture(autouse=True)
def fresh_db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    auth._failures.clear()
    dns_sync._unused_since.clear()
    dns_sync.last_result = None
    yield


@pytest.fixture
def anon():
    """Browser yang belum login."""
    with TestClient(app) as c:
        yield c


@pytest.fixture
def client(anon):
    """Browser yang sudah login sebagai admin lewat form. auth=ADMIN hanya berpengaruh pada /api."""
    r = anon.post("/login", data={"username": ADMIN[0], "password": ADMIN[1]}, follow_redirects=False)
    assert r.status_code == 303
    return anon


@pytest.fixture
def db():
    with SessionLocal() as s:
        yield s


def container(name, labels=None, state="running", ports=None, networks=None):
    return {
        "id": name[:12], "name": name, "image": f"{name}:latest", "state": state,
        "labels": labels or {}, "ports": ports or [], "networks": networks if networks is not None else {"proxy": "172.18.0.10"},
    }


def register(client, name="vm-b"):
    r = client.post("/api/agent/register", json={"name": name}, headers={"Authorization": "Bearer enroll-123"})
    assert r.status_code == 200, r.text
    return r.json()["token"]


def approve_claim(client, node_id=1, approve=True):
    claim = next(n["claim"] for n in client.get("/api/nodes", auth=ADMIN).json() if n["id"] == node_id)
    r = client.post(f"/api/nodes/{node_id}/claim", auth=ADMIN, json={"claim": claim, "approve": approve})
    assert r.status_code == 200, r.text


def report(client, token, containers, **extra):
    body = {"agent_version": "test", "internal_ip": "10.0.0.11", "docker_network": "proxy",
            "containers": containers, **extra}
    r = client.post("/api/agent/report", json=body, headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    return r.json()


def get_config(client, token):
    r = client.get("/api/agent/config", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, r.text
    return r.json()
