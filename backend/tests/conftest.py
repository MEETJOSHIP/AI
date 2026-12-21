"""Shared test setup. Run from the repository root:  python -m pytest

Tests use a throwaway SQLite database, so PostgreSQL/Docker is not needed, and they never
touch the network: NOC TCP checks and OSV.dev lookups are replaced with fakes.
"""
import os
import tempfile

_db_dir = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_db_dir, "test.db").replace("\\", "/")
os.environ["JWT_SECRET_KEY"] = "test-secret-key-for-automated-tests-only-0123456789"
os.environ["AUTO_MIGRATE"] = "false"   # tests build the schema themselves
os.environ["NOC_SAMPLER"] = "false"    # no background thread
os.environ["COPILOT_ENGINE"] = "rules"  # never call the Claude API from tests
os.environ["INGEST_API_KEY"] = "test-ingest-key"
os.environ.pop("ANTHROPIC_API_KEY", None)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend import models  # noqa: E402
from backend.database import Base, SessionLocal, engine  # noqa: E402
from backend.limiter import limiter  # noqa: E402
from backend.main import app  # noqa: E402
from backend.services import devsecops, noc  # noqa: E402

PASSWORD = "password123"
REAL_TCP_CHECK = noc.tcp_check  # kept before the autouse fixture replaces it


def fake_tcp_check(host, port, timeout=noc.CONNECT_TIMEOUT_S):
    if port == 9:  # "discard" port: used by tests as the unreachable target
        return "down", None, "Connection refused"
    return "up", 12.5, None


def fake_osv(url, body=None):
    raise OSError("network disabled in tests")


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    monkeypatch.setattr(noc, "tcp_check", fake_tcp_check)
    monkeypatch.setattr(devsecops, "http_json", fake_osv)


@pytest.fixture()
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    limiter.reset()
    with TestClient(app) as c:
        yield c


def register(client, email="ann@example.com", password=PASSWORD, name="Ann"):
    return client.post("/api/auth/register", json={"email": email, "password": password, "full_name": name})


def login(client, email="ann@example.com", password=PASSWORD):
    r = client.post("/api/auth/login", data={"username": email, "password": password})
    assert r.status_code == 200, r.text
    return r.json()


def login_headers(client, email="ann@example.com", password=PASSWORD):
    return {"Authorization": f"Bearer {login(client, email, password)['access_token']}"}


def set_role(email, role):
    session = SessionLocal()
    try:
        user = session.query(models.User).filter(models.User.email == email).one()
        user.role = role
        session.commit()
    finally:
        session.close()


@pytest.fixture()
def auth(client):
    register(client)
    headers = login_headers(client)
    client.cookies.clear()  # Bearer-only, so tests exercise exactly one auth scheme
    return headers
