"""Blackbox tests: they talk to a running AegisAI API over HTTP and know nothing of its code.

    AEGIS_BASE_URL     default http://127.0.0.1:8000
    AEGIS_EMAIL        default admin@example.com   (a seeded admin)
    AEGIS_PASSWORD     default $SEED_PASSWORD
    INGEST_API_KEY     read from the environment, else from backend/.env

Run:  python -m pytest blackbox   (after `python -m backend.manage seed` and starting the API)
"""
import os
import uuid
from pathlib import Path

import httpx
import pytest
from dotenv import dotenv_values

BASE_URL = os.getenv("AEGIS_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
ENV_FILE = dotenv_values(Path(__file__).resolve().parents[1] / "backend" / ".env")


def _setting(name, default=None):
    return os.getenv(name) or ENV_FILE.get(name) or default


@pytest.fixture(scope="session")
def base_url():
    try:
        httpx.get(f"{BASE_URL}/api/health", timeout=5).raise_for_status()
    except httpx.HTTPError as exc:
        pytest.skip(f"AegisAI API not reachable at {BASE_URL}: {exc}")
    return BASE_URL


@pytest.fixture(scope="session")
def admin_creds():
    password = _setting("AEGIS_PASSWORD") or _setting("SEED_PASSWORD")
    if not password:
        pytest.skip("Set AEGIS_PASSWORD (or SEED_PASSWORD) to the seeded admin's password")
    return _setting("AEGIS_EMAIL", "admin@example.com"), password


@pytest.fixture(scope="session")
def admin_token(base_url, admin_creds):
    r = httpx.post(f"{base_url}/api/auth/login", data={"username": admin_creds[0], "password": admin_creds[1]}, timeout=10)
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


@pytest.fixture()
def api(base_url, admin_token):
    """Bearer-token client with no cookie jar (how scripts and integrations call the API)."""
    with httpx.Client(base_url=base_url, headers={"Authorization": f"Bearer {admin_token}"}, timeout=30) as c:
        yield c


@pytest.fixture()
def anon(base_url):
    with httpx.Client(base_url=base_url, timeout=30) as c:
        yield c


@pytest.fixture(scope="session")
def analyst(base_url):
    """A brand-new self-registered account (lowest privileges)."""
    email = f"bb-{uuid.uuid4().hex[:10]}@example.com"
    password = "blackbox-pass-123"
    r = httpx.post(f"{base_url}/api/auth/register", json={"email": email, "password": password, "full_name": "Blackbox Tester"}, timeout=10)
    assert r.status_code in (200, 201), r.text
    r = httpx.post(f"{base_url}/api/auth/login", data={"username": email, "password": password}, timeout=10)
    assert r.status_code == 200, r.text
    return {"email": email, "token": r.json()["access_token"], "id": None}


class Secret(str):
    """A str whose repr is masked, so pytest tracebacks never print the key."""

    def __repr__(self):
        return "'***'"


@pytest.fixture(scope="session")
def ingest_key():
    key = _setting("INGEST_API_KEY")
    if not key:
        pytest.skip("INGEST_API_KEY is not configured")
    return Secret(key)
