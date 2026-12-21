"""API tests. Run from the repository root:  python -m pytest backend/tests -q

They use a throwaway SQLite database, so PostgreSQL/Docker is not needed.
"""
import os
import tempfile
import uuid

_db_dir = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_db_dir, "test.db").replace("\\", "/")
os.environ["JWT_SECRET_KEY"] = "test-secret-key-for-automated-tests-only-0123456789"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from backend import models  # noqa: E402
from backend.database import Base, SessionLocal, engine  # noqa: E402
from backend.limiter import limiter  # noqa: E402
from backend.main import app  # noqa: E402


@pytest.fixture()
def client():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    limiter.reset()
    with TestClient(app) as c:
        yield c


def register(client, email="ann@example.com", password="password123", name="Ann"):
    return client.post("/api/auth/register", json={"email": email, "password": password, "full_name": name})


def login_headers(client, email="ann@example.com", password="password123"):
    r = client.post("/api/auth/login", data={"username": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def set_role(email, role):
    db = SessionLocal()
    try:
        user = db.query(models.User).filter(models.User.email == email).one()
        user.role = role
        db.commit()
    finally:
        db.close()


@pytest.fixture()
def auth(client):
    register(client)
    return login_headers(client)


# ---------------------------------------------------------------- auth

def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_register_rejects_short_password(client):
    assert register(client, password="short").status_code == 422


def test_register_ignores_requested_role_and_normalizes_email(client):
    r = client.post("/api/auth/register", json={"email": "Boss@Example.com", "password": "password123",
                                                "full_name": "Boss", "role": "admin"})
    assert r.status_code == 201
    assert r.json()["role"] == "soc_analyst"
    assert r.json()["email"] == "boss@example.com"


def test_duplicate_email_rejected(client):
    register(client)
    assert register(client).status_code == 400


def test_login_and_me(client):
    register(client)
    assert client.post("/api/auth/login", data={"username": "ann@example.com", "password": "nope-nope"}).status_code == 401
    headers = login_headers(client, email="ANN@example.com")
    assert client.get("/api/auth/me", headers=headers).json()["email"] == "ann@example.com"


def test_protected_routes_require_token(client):
    for path in ("/api/incidents/summary", "/api/users/", "/api/soc/overview", "/api/analytics/overview"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer junk"}).status_code == 401


def test_login_rate_limited(client):
    register(client)
    codes = [client.post("/api/auth/login", data={"username": "ann@example.com", "password": "x"}).status_code
             for _ in range(7)]
    assert 429 in codes


# ---------------------------------------------------------------- incidents

def test_incident_crud_and_summary(client, auth):
    r = client.post("/api/incidents/", headers=auth, json={"title": "Malware", "severity": "critical"})
    assert r.status_code == 201
    iid = r.json()["id"]
    client.post("/api/incidents/", headers=auth, json={"title": "Phish", "severity": "high"})

    assert client.get("/api/incidents/summary", headers=auth).json() == {
        "critical": 1, "high": 1, "medium": 0, "low": 0, "total": 2}
    assert len(client.get("/api/incidents/?severity=critical", headers=auth).json()) == 1

    r = client.patch(f"/api/incidents/{iid}", headers=auth, json={"status": "investigating"})
    assert r.status_code == 200 and r.json()["status"] == "investigating"


def test_incident_timestamps_are_timezone_aware(client, auth):
    body = client.post("/api/incidents/", headers=auth, json={"title": "tz"}).json()
    for field in ("created_at", "updated_at"):
        assert body[field].endswith("Z") or body[field].endswith("+00:00"), body[field]


def test_incident_validation(client, auth):
    assert client.post("/api/incidents/", headers=auth, json={"title": ""}).status_code == 422
    assert client.post("/api/incidents/", headers=auth,
                       json={"title": "x", "assigned_to": str(uuid.uuid4())}).status_code == 422
    iid = client.post("/api/incidents/", headers=auth, json={"title": "x"}).json()["id"]
    assert client.patch(f"/api/incidents/{iid}", headers=auth, json={"status": None}).status_code == 422
    assert client.patch(f"/api/incidents/{uuid.uuid4()}", headers=auth, json={"title": "y"}).status_code == 404


def test_only_admin_or_manager_can_delete(client, auth):
    iid = client.post("/api/incidents/", headers=auth, json={"title": "x"}).json()["id"]
    assert client.delete(f"/api/incidents/{iid}", headers=auth).status_code == 403
    set_role("ann@example.com", models.Role.manager)
    assert client.delete(f"/api/incidents/{iid}", headers=auth).status_code == 204
    assert client.delete(f"/api/incidents/{iid}", headers=auth).status_code == 404


# ---------------------------------------------------------------- users

def test_role_management(client, auth):
    register(client, email="bob@example.com", name="Bob")
    users = client.get("/api/users/", headers=auth).json()
    assert {u["email"] for u in users} == {"ann@example.com", "bob@example.com"}
    bob_id = next(u["id"] for u in users if u["email"] == "bob@example.com")
    ann_id = next(u["id"] for u in users if u["email"] == "ann@example.com")

    # Non-admins cannot change roles
    assert client.patch(f"/api/users/{bob_id}/role", headers=auth, json={"role": "admin"}).status_code == 403

    set_role("ann@example.com", models.Role.admin)
    r = client.patch(f"/api/users/{bob_id}/role", headers=auth, json={"role": "noc_engineer"})
    assert r.status_code == 200 and r.json()["role"] == "noc_engineer"
    assert client.patch(f"/api/users/{bob_id}/role", headers=auth, json={"role": "wizard"}).status_code == 422

    # The last admin cannot demote themselves
    assert client.patch(f"/api/users/{ann_id}/role", headers=auth, json={"role": "manager"}).status_code == 400


# ---------------------------------------------------------------- modules

@pytest.mark.parametrize("path,keys", [
    ("/api/dashboard/overview", {"kpis", "alerts", "traffic", "recommendations", "threat_map"}),
    ("/api/soc/overview", {"stats", "alerts", "techniques", "tactics", "top_sources"}),
    ("/api/noc/overview", {"stats", "devices", "links", "bandwidth"}),
    ("/api/cloud/overview", {"stats", "providers", "cost_by_service", "findings", "compliance"}),
    ("/api/devsecops/overview", {"stats", "vulnerability_totals", "repositories", "pipelines", "images"}),
    ("/api/twin/topology", {"zones", "nodes", "edges"}),
])
def test_module_endpoints(client, auth, path, keys):
    r = client.get(path, headers=auth)
    assert r.status_code == 200
    body = r.json()
    assert body["simulated"] is True
    assert keys <= body.keys()


def test_module_data_is_stable_between_polls(client, auth):
    a = client.get("/api/noc/overview", headers=auth).json()
    b = client.get("/api/noc/overview", headers=auth).json()
    # Same time bucket (15s) in practically every run; allow one bucket rollover
    assert a["devices"] == b["devices"] or a["stats"]["devices_total"] == b["stats"]["devices_total"]


def test_twin_edges_reference_nodes(client, auth):
    twin = client.get("/api/twin/topology", headers=auth).json()
    ids = {n["id"] for n in twin["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in twin["edges"])
    assert {n["zone"] for n in twin["nodes"]} <= set(twin["zones"])


# ---------------------------------------------------------------- analytics & reports

def test_analytics_counts_real_incidents(client, auth):
    client.post("/api/incidents/", headers=auth, json={"title": "a", "severity": "low"})
    iid = client.post("/api/incidents/", headers=auth, json={"title": "b", "severity": "critical"}).json()["id"]
    client.patch(f"/api/incidents/{iid}", headers=auth, json={"status": "resolved"})

    data = client.get("/api/analytics/overview", headers=auth).json()
    inc = data["incidents"]
    assert inc["total"] == 2
    assert inc["by_status"]["resolved"] == 1
    assert inc["mttr_hours"] is not None
    assert len(inc["trend"]) == 14
    assert inc["trend"][-1]["low"] == 1 and inc["trend"][-1]["critical"] == 1
    assert data["alerts"]["simulated"] is True


@pytest.mark.parametrize("report", ["executive", "security", "compliance"])
def test_reports(client, auth, report):
    assert any(r["id"] == report for r in client.get("/api/reports", headers=auth).json())
    body = client.get(f"/api/reports/{report}", headers=auth).json()
    assert body["generated_by"] == "Ann"
    assert body["sections"][0]["simulated"] is False
    assert len(body["sections"]) >= 2


def test_unknown_report_404(client, auth):
    assert client.get("/api/reports/nope", headers=auth).status_code == 404


# ---------------------------------------------------------------- simulator

def test_simulator(client, auth):
    scenarios = client.get("/api/simulator/scenarios", headers=auth).json()
    assert {s["id"] for s in scenarios} >= {"phishing", "ransomware"}
    r = client.post("/api/simulator/run", headers=auth, json={"scenario": "ransomware"})
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] in {"contained", "detected_not_contained", "missed"}
    assert 0 <= body["detection_rate"] <= 100
    assert body["incident_id"] is None
    assert client.post("/api/simulator/run", headers=auth, json={"scenario": "nope"}).status_code == 404


def test_simulator_chain_stops_after_block(client, auth):
    for _ in range(40):
        body = client.post("/api/simulator/run", headers=auth, json={"scenario": "ransomware"}).json()
        steps = body["steps"]
        blocked_at = next((i for i, s in enumerate(steps) if s["blocked"]), None)
        if blocked_at is None:
            assert all(s["reached"] for s in steps)
            assert body["contained_at_step"] is None
            continue
        assert body["verdict"] == "contained"
        assert body["contained_at_step"] == blocked_at + 1
        assert all(s["reached"] for s in steps[: blocked_at + 1])
        for s in steps[blocked_at + 1:]:
            assert not s["reached"] and not s["detected"] and s["time_offset_s"] is None


def test_simulator_creates_incident_when_not_contained(client, auth):
    # Runs are random; try until one is not contained (probability per run is well above 10%)
    for _ in range(60):
        body = client.post("/api/simulator/run", headers=auth,
                           json={"scenario": "data_exfiltration", "create_incident": True}).json()
        if body["verdict"] != "contained":
            assert body["incident_id"]
            incidents = client.get("/api/incidents/", headers=auth).json()
            assert any(i["id"] == body["incident_id"] and i["title"].startswith("[Simulation]") for i in incidents)
            return
        assert body["incident_id"] is None
    pytest.fail("No uncontained run in 60 attempts")


# ---------------------------------------------------------------- copilot

def ask(client, auth, q):
    r = client.post("/api/copilot/ask", headers=auth, json={"question": q})
    assert r.status_code == 200
    assert r.json()["engine"] == "rule-based"
    return r.json()["answer"]


def test_copilot_answers_from_database(client, auth):
    assert "0 open incident" in ask(client, auth, "How many open critical incidents are there?")
    client.post("/api/incidents/", headers=auth, json={"title": "Ransomware on FS-01", "severity": "critical"})
    answer = ask(client, auth, "How many open critical incidents are there?")
    assert "1 open incident" in answer and "Ransomware on FS-01" in answer
    assert "Ransomware on FS-01" in ask(client, auth, "Which incidents are unassigned?")
    assert "no open incidents assigned to you" in ask(client, auth, "Show my assigned incidents")
    assert "Ransomware on FS-01" in ask(client, auth, "What are the latest incidents?")


def test_copilot_module_questions_and_fallback(client, auth):
    assert "devices are up" in ask(client, auth, "Which network devices are down?")
    assert "cloud spend" in ask(client, auth, "What are the top cloud findings?")
    assert "MITRE" in ask(client, auth, "Which MITRE techniques are most active?")
    assert "Open incidents" in ask(client, auth, "Give me a security posture summary")
    assert "don't have an answer" in ask(client, auth, "What's the weather like?")
    assert client.post("/api/copilot/ask", headers=auth, json={"question": ""}).status_code == 422
