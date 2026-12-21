"""API tests through FastAPI's TestClient (in-process, SQLite, no network)."""
import uuid
from types import SimpleNamespace

import pytest

from backend import models
from backend.limiter import limiter
from backend.services import copilot_ai
from backend.tests.conftest import PASSWORD, login, login_headers, register, set_role


def fail_logins(client, n=5, email="ann@example.com"):
    limiter.reset()  # the fixture's own login counts against the 5/minute limit
    for _ in range(n):
        assert client.post("/api/auth/login", data={"username": email, "password": "wrong-pass"}).status_code == 401


# ---------------------------------------------------------------- auth

def test_health(client):
    assert client.get("/api/health").json() == {"status": "ok"}


def test_register_rejects_short_password(client):
    assert register(client, password="short").status_code == 422


def test_register_ignores_requested_role_and_normalizes_email(client):
    r = client.post("/api/auth/register", json={"email": "Boss@Example.com", "password": PASSWORD,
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
    client.cookies.clear()
    me = client.get("/api/auth/me", headers=headers).json()
    assert me["email"] == "ann@example.com" and me["csrf_token"]


def test_protected_routes_require_token(client):
    for path in ("/api/incidents/summary", "/api/users/", "/api/soc/overview", "/api/analytics/overview", "/api/audit/"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer junk"}).status_code == 401


def test_login_rate_limited_and_recorded_as_security_event(client, db):
    register(client)
    codes = [client.post("/api/auth/login", data={"username": "ann@example.com", "password": "x"}).status_code
             for _ in range(7)]
    assert 429 in codes
    assert db.query(models.SecurityEvent).filter_by(event_type="auth.rate_limited").count() >= 1
    rules = {a.rule for a in db.query(models.Alert)}
    assert {"rate_limited", "brute_force_ip", "brute_force_account"} <= rules


# ---------------------------------------------------------------- cookie session + CSRF

def test_login_sets_httponly_session_cookie(client):
    register(client)
    r = client.post("/api/auth/login", data={"username": "ann@example.com", "password": PASSWORD})
    cookie = r.headers["set-cookie"].lower()
    assert "aegis_session=" in cookie and "httponly" in cookie and "samesite=lax" in cookie
    assert r.json()["csrf_token"]


def test_cookie_session_reads_without_csrf_but_writes_need_it(client):
    register(client)
    csrf = login(client)["csrf_token"]
    assert client.get("/api/auth/me").status_code == 200  # cookie alone is enough for GET

    body = {"title": "via cookie"}
    assert client.post("/api/incidents/", json=body).status_code == 403
    assert client.post("/api/incidents/", json=body, headers={"X-CSRF-Token": "wrong"}).status_code == 403
    assert client.post("/api/incidents/", json=body, headers={"X-CSRF-Token": csrf}).status_code == 201
    assert client.get("/api/auth/me").json()["csrf_token"] == csrf


def test_csrf_token_is_bound_to_the_session(client):
    register(client)
    register(client, email="bob@example.com", name="Bob")
    bob_csrf = login(client, email="bob@example.com")["csrf_token"]
    client.cookies.clear()
    login(client)  # Ann's cookie now
    r = client.post("/api/incidents/", json={"title": "x"}, headers={"X-CSRF-Token": bob_csrf})
    assert r.status_code == 403


def test_bearer_requests_need_no_csrf(client, auth):
    assert client.post("/api/incidents/", json={"title": "api client"}, headers=auth).status_code == 201


def test_logout_clears_cookie(client):
    register(client)
    login(client)
    assert client.get("/api/auth/me").status_code == 200
    r = client.post("/api/auth/logout")
    assert r.status_code == 204 and "aegis_session=" in r.headers["set-cookie"]
    assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/logout").status_code == 204  # idempotent


def test_forged_cookie_rejected(client):
    client.cookies.set("aegis_session", "aaa.bbb.ccc")
    assert client.get("/api/auth/me").status_code == 401


# ---------------------------------------------------------------- incidents

def test_incident_crud_and_summary(client, auth):
    r = client.post("/api/incidents/", headers=auth, json={"title": "Malware", "severity": "critical"})
    assert r.status_code == 201
    iid = r.json()["id"]
    client.post("/api/incidents/", headers=auth, json={"title": "Phish", "severity": "high"})

    assert client.get("/api/incidents/summary", headers=auth).json() == {
        "critical": 1, "high": 1, "medium": 0, "low": 0, "total": 2}
    page = client.get("/api/incidents/?severity=critical", headers=auth).json()
    assert page["total"] == 1 and len(page["items"]) == 1

    r = client.patch(f"/api/incidents/{iid}", headers=auth, json={"status": "investigating"})
    assert r.status_code == 200 and r.json()["status"] == "investigating"


def test_incident_paging(client, auth):
    for i in range(7):
        client.post("/api/incidents/", headers=auth, json={"title": f"inc {i}"})
    p1 = client.get("/api/incidents/?limit=3&offset=0", headers=auth).json()
    p2 = client.get("/api/incidents/?limit=3&offset=3", headers=auth).json()
    p3 = client.get("/api/incidents/?limit=3&offset=6", headers=auth).json()
    assert p1["total"] == p2["total"] == p3["total"] == 7
    assert [len(p["items"]) for p in (p1, p2, p3)] == [3, 3, 1]
    ids = [i["id"] for p in (p1, p2, p3) for i in p["items"]]
    assert len(set(ids)) == 7  # no overlap, nothing skipped
    assert client.get("/api/incidents/?offset=50", headers=auth).json()["items"] == []


@pytest.mark.parametrize("query", ["limit=0", "limit=201", "offset=-1", "limit=abc"])
def test_incident_paging_bounds(client, auth, query):
    assert client.get(f"/api/incidents/?{query}", headers=auth).status_code == 422


def test_incident_timestamps_are_timezone_aware(client, auth):
    body = client.post("/api/incidents/", headers=auth, json={"title": "tz"}).json()
    for field in ("created_at", "updated_at"):
        assert body[field].endswith("Z") or body[field].endswith("+00:00"), body[field]


def test_incident_validation(client, auth):
    assert client.post("/api/incidents/", headers=auth, json={"title": ""}).status_code == 422
    assert client.post("/api/incidents/", headers=auth, json={"title": "x" * 201}).status_code == 422
    assert client.post("/api/incidents/", headers=auth, json={"title": "x" * 200}).status_code == 201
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


def test_granting_admin_raises_soc_alert(client, auth, db):
    register(client, email="bob@example.com", name="Bob")
    set_role("ann@example.com", models.Role.admin)
    bob_id = next(u["id"] for u in client.get("/api/users/", headers=auth).json() if u["email"] == "bob@example.com")
    client.patch(f"/api/users/{bob_id}/role", headers=auth, json={"role": "admin"})
    alert = db.query(models.Alert).filter_by(rule="admin_granted").one()
    assert alert.technique == "T1098" and "bob@example.com" in alert.title


# ---------------------------------------------------------------- audit log

def test_audit_log_records_actions_and_is_restricted(client, auth):
    iid = client.post("/api/incidents/", headers=auth, json={"title": "Audited"}).json()["id"]
    client.patch(f"/api/incidents/{iid}", headers=auth, json={"severity": "high"})
    assert client.get("/api/audit/", headers=auth).status_code == 403  # analysts cannot read it

    set_role("ann@example.com", models.Role.manager)
    client.delete(f"/api/incidents/{iid}", headers=auth)
    log = client.get("/api/audit/", headers=auth).json()
    actions = [e["action"] for e in log["items"]]
    for expected in ("auth.register", "auth.login", "incident.created", "incident.updated", "incident.deleted"):
        assert expected in actions
    assert set(log["actions"]) >= set(actions)
    updated = next(e for e in log["items"] if e["action"] == "incident.updated")
    assert updated["detail"]["changes"]["severity"] == {"from": "medium", "to": "high"}
    assert updated["actor_email"] == "ann@example.com"
    only = client.get("/api/audit/?action=incident.deleted", headers=auth).json()
    assert only["total"] == 1 and only["items"][0]["target_id"] == iid


def test_failed_login_is_audited_without_password(client, db):
    register(client)
    client.post("/api/auth/login", data={"username": "ann@example.com", "password": "Secret-Guess-1"})
    entry = db.query(models.AuditLog).filter_by(action="auth.login_failed").one()
    assert entry.actor_email == "ann@example.com"
    assert "Secret-Guess-1" not in str(entry.detail)


# ---------------------------------------------------------------- SOC

def test_soc_overview_from_real_events(client, auth):
    fail_logins(client)
    soc = client.get("/api/soc/overview", headers=auth).json()
    assert soc["simulated"] is False
    assert soc["stats"]["failed_logins_24h"] == 5
    assert soc["stats"]["open_alerts"] >= 1
    assert any(t["id"] == "T1110" for t in soc["techniques"])
    assert soc["top_sources"][0]["failed_logins"] == 5


def test_alert_acknowledge(client, auth):
    fail_logins(client)
    alert_id = client.get("/api/soc/overview", headers=auth).json()["alerts"][0]["id"]
    r = client.patch(f"/api/soc/alerts/{alert_id}", headers=auth, json={"status": "acknowledged"})
    assert r.status_code == 200 and r.json()["status"] == "acknowledged"
    assert client.patch(f"/api/soc/alerts/{alert_id}", headers=auth, json={"status": "closed"}).status_code == 422
    assert client.patch("/api/soc/alerts/99999", headers=auth, json={"status": "open"}).status_code == 404
    set_role("ann@example.com", models.Role.noc_engineer)
    assert client.patch(f"/api/soc/alerts/{alert_id}", headers=auth, json={"status": "open"}).status_code == 403


INGEST = {"X-API-Key": "test-ingest-key"}


def test_ingest_requires_key(client):
    event = [{"event_type": "edr.block", "source": "edr", "message": "x"}]
    assert client.post("/api/soc/events", json=event).status_code == 401
    assert client.post("/api/soc/events", json=event, headers={"X-API-Key": "nope"}).status_code == 401
    # Auth is checked before the body, so an anonymous caller can't probe the schema
    assert client.post("/api/soc/events", json={"junk": 1}).status_code == 401


def test_ingest_disabled_without_server_key(client, monkeypatch):
    monkeypatch.setenv("INGEST_API_KEY", "")
    assert client.post("/api/soc/events", json=[], headers=INGEST).status_code == 503


def test_ingest_raises_alert_for_high_severity(client, auth):
    events = [
        {"event_type": "edr.process_blocked", "source": "edr", "severity": "high", "message": "PowerShell blocked",
         "src_ip": "10.0.0.5", "technique": "T1059.001"},
        {"event_type": "fw.allow", "source": "firewall", "severity": "low", "message": "Allowed 443"},
    ]
    r = client.post("/api/soc/events", json=events, headers=INGEST)
    assert r.status_code == 202 and r.json()["accepted"] == 2 and len(r.json()["alerts"]) == 1
    soc = client.get("/api/soc/overview", headers=auth).json()
    assert soc["stats"]["events_24h"] == 3  # 2 ingested + Ann's login
    alert = soc["alerts"][0]
    assert alert["text"] == "PowerShell blocked" and alert["technique"] == "T1059.001"
    assert any(t["tactic"] == "Execution" for t in soc["techniques"])


@pytest.mark.parametrize("bad", [
    {"event_type": "Bad Type", "source": "s", "message": "m"},
    {"event_type": "ok", "source": "s", "message": "m", "src_ip": "999.1.1.1"},
    {"event_type": "ok", "source": "s", "message": "m", "technique": "T12"},
    {"event_type": "ok", "source": "s", "message": ""},
    {"event_type": "ok", "source": "s", "message": "m", "severity": "urgent"},
    {"event_type": "ok", "source": "s", "message": "m", "extra": True},
])
def test_ingest_validation(client, bad):
    assert client.post("/api/soc/events", json=[bad], headers=INGEST).status_code == 422


def test_ingest_batch_bounds(client):
    one = {"event_type": "ok", "source": "s", "message": "m"}
    assert client.post("/api/soc/events", json=[], headers=INGEST).status_code == 422
    assert client.post("/api/soc/events", json=[one] * 101, headers=INGEST).status_code == 422
    assert client.post("/api/soc/events", json=[one] * 100, headers=INGEST).status_code == 202


# ---------------------------------------------------------------- NOC / twin

def test_noc_overview_checks_default_targets(client, auth):
    noc = client.get("/api/noc/overview", headers=auth).json()
    assert noc["simulated"] is False
    assert noc["stats"]["targets_total"] >= 5
    assert noc["stats"]["targets_up"] == noc["stats"]["targets_total"]  # fake checker: all up
    assert {"cpu", "memory", "disk", "hostname"} <= noc["host"].keys()
    assert all(t["latency_ms"] == 12.5 for t in noc["targets"])


def test_noc_targets_crud_and_roles(client, auth):
    target = {"name": "Old printer", "host": "192.0.2.10", "port": 9, "zone": "local", "kind": "service"}
    assert client.post("/api/noc/targets", headers=auth, json=target).status_code == 403
    set_role("ann@example.com", models.Role.noc_engineer)
    r = client.post("/api/noc/targets", headers=auth, json=target)
    assert r.status_code == 201 and r.json()["status"] == "down" and r.json()["error"] == "Connection refused"
    assert client.post("/api/noc/targets", headers=auth, json=target).status_code == 400  # duplicate name
    noc = client.get("/api/noc/overview", headers=auth).json()
    assert noc["stats"]["targets_down"] == 1
    assert client.delete(f"/api/noc/targets/{r.json()['id']}", headers=auth).status_code == 204
    assert client.delete(f"/api/noc/targets/{r.json()['id']}", headers=auth).status_code == 404


@pytest.mark.parametrize("field,value", [
    ("port", 0), ("port", 65536), ("host", "bad host!"), ("host", "-leading.example.com"),
    ("zone", "mars"), ("kind", "toaster"), ("name", "   "),
])
def test_noc_target_validation(client, auth, field, value):
    set_role("ann@example.com", models.Role.admin)
    target = {"name": "T", "host": "example.com", "port": 443, "zone": "internet", "kind": "web", field: value}
    assert client.post("/api/noc/targets", headers=auth, json=target).status_code == 422


def test_noc_target_port_boundaries_accepted(client, auth):
    set_role("ann@example.com", models.Role.admin)
    for i, port in enumerate((1, 65535)):
        r = client.post("/api/noc/targets", headers=auth,
                        json={"name": f"edge{i}", "host": "2001:db8::1", "port": port})
        assert r.status_code == 201, r.text


def test_twin_is_built_from_noc_targets(client, auth):
    twin = client.get("/api/twin/topology", headers=auth).json()
    ids = {n["id"] for n in twin["nodes"]}
    assert "host" in ids
    assert all(e["source"] in ids and e["target"] in ids for e in twin["edges"])
    assert {n["zone"] for n in twin["nodes"]} <= set(twin["zones"])
    assert len(twin["edges"]) == len(twin["nodes"]) - 1


# ---------------------------------------------------------------- DevSecOps / dashboard / cloud

def test_devsecops_before_and_after_scan(client, auth):
    before = client.get("/api/devsecops/overview", headers=auth).json()
    assert before["simulated"] is False and before["scan"] is None
    assert before["git"]["available"] is True and before["git"]["commits"]

    r = client.post("/api/devsecops/scan", headers=auth)
    assert r.status_code == 200
    scan = r.json()
    assert scan["status"] == "partial" and "OSV.dev lookup failed" in scan["error"]  # network is faked off
    assert scan["dependencies"]["by_ecosystem"]["PyPI"] >= 10
    assert scan["scanned_files"] > 20
    for s in scan["secrets"]:  # previews never include the full value
        assert "…" in s["preview"]
    after = client.get("/api/devsecops/overview", headers=auth).json()
    assert after["scan"]["id"] == scan["id"]


def test_dashboard_overview_is_live(client, auth):
    dash = client.get("/api/dashboard/overview", headers=auth).json()
    assert dash["simulated"] is False
    keys = {k["key"]: k for k in dash["kpis"]}
    assert keys["security_score"]["value"] == 100  # nothing open yet
    assert keys["patch_health"]["value"] is None   # no scan yet
    assert any("DevSecOps scan" in r for r in dash["recommendations"])
    client.post("/api/incidents/", headers=auth, json={"title": "bad", "severity": "critical"})
    dash = client.get("/api/dashboard/overview", headers=auth).json()
    assert next(k for k in dash["kpis"] if k["key"] == "security_score")["value"] == 85
    assert dash["recommendations"][0].startswith("Triage 1 open critical")


def test_cloud_is_labelled_simulated(client, auth):
    cloud = client.get("/api/cloud/overview", headers=auth).json()
    assert cloud["simulated"] is True
    assert {"stats", "providers", "cost_by_service", "findings", "compliance"} <= cloud.keys()


# ---------------------------------------------------------------- analytics & reports

def test_analytics_counts_real_incidents_and_alerts(client, auth):
    client.post("/api/incidents/", headers=auth, json={"title": "a", "severity": "low"})
    iid = client.post("/api/incidents/", headers=auth, json={"title": "b", "severity": "critical"}).json()["id"]
    client.patch(f"/api/incidents/{iid}", headers=auth, json={"status": "resolved"})
    fail_logins(client)

    data = client.get("/api/analytics/overview", headers=auth).json()
    inc = data["incidents"]
    assert inc["total"] == 2
    assert inc["by_status"]["resolved"] == 1
    assert inc["mttr_hours"] is not None
    assert len(inc["trend"]) == 14
    assert inc["trend"][-1]["low"] == 1 and inc["trend"][-1]["critical"] == 1
    assert data["alerts"]["simulated"] is False
    today = data["alerts"]["trend"][-1]
    assert today["events"] >= 6 and today["alerts"] >= 1  # 1 login + 5 failures


@pytest.mark.parametrize("report,simulated", [("executive", False), ("security", False), ("compliance", True)])
def test_reports(client, auth, report, simulated):
    assert any(r["id"] == report for r in client.get("/api/reports", headers=auth).json())
    body = client.get(f"/api/reports/{report}", headers=auth).json()
    assert body["generated_by"] == "Ann"
    assert body["sections"][0]["simulated"] is False
    assert len(body["sections"]) >= 2
    assert body["sections"][-1]["simulated"] is simulated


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
            items = client.get("/api/incidents/", headers=auth).json()["items"]
            assert any(i["id"] == body["incident_id"] and i["title"].startswith("[Simulation]") for i in items)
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
    assert "monitored targets are up" in ask(client, auth, "Are any monitored services down?")
    assert "simulated" in ask(client, auth, "What are the top cloud findings?")
    assert "No detections" in ask(client, auth, "Which MITRE techniques are most active?")
    assert "open alert" in ask(client, auth, "What are the open SOC alerts?")
    assert "No DevSecOps scan" in ask(client, auth, "Do we have vulnerable dependencies or leaked secrets?")
    assert "Open incidents" in ask(client, auth, "Give me a security posture summary")
    assert "don't have an answer" in ask(client, auth, "What's the weather like?")
    assert client.post("/api/copilot/ask", headers=auth, json={"question": ""}).status_code == 422
    assert client.post("/api/copilot/ask", headers=auth, json={"question": "x" * 501}).status_code == 422
    assert client.get("/api/copilot/info", headers=auth).json() == {"engine": "rule-based", "model": None}


def _block(**kw):
    return SimpleNamespace(**kw)


class FakeAnthropic:
    """Stands in for anthropic.Anthropic: replays scripted responses and records requests."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kwargs):
        self.requests.append(kwargs)
        return self.responses.pop(0)


def test_copilot_uses_claude_when_enabled(client, auth, monkeypatch):
    client.post("/api/incidents/", headers=auth, json={"title": "Disk full", "severity": "critical"})
    fake = FakeAnthropic([
        _block(stop_reason="tool_use", content=[_block(type="tool_use", id="tu_1", name="get_incident_stats", input={})]),
        _block(stop_reason="end_turn", content=[_block(type="text", text="1 open critical incident.")]),
    ])
    monkeypatch.setenv("COPILOT_ENGINE", "claude")
    monkeypatch.setattr(copilot_ai, "make_client", lambda: fake)

    r = client.post("/api/copilot/ask", headers=auth, json={"question": "How bad is it?"})
    assert r.json() == {"answer": "1 open critical incident.", "engine": "claude", "model": copilot_ai.MODEL, "notice": None}
    tool_result = fake.requests[1]["messages"][-1]["content"][0]
    assert tool_result["tool_use_id"] == "tu_1" and '"critical":1' in tool_result["content"]


def test_copilot_falls_back_when_claude_fails(client, auth, monkeypatch):
    import anthropic

    def broken():
        raise anthropic.APIConnectionError(request=None)  # type: ignore[arg-type]

    monkeypatch.setenv("COPILOT_ENGINE", "claude")
    monkeypatch.setattr(copilot_ai, "make_client", broken)
    body = client.post("/api/copilot/ask", headers=auth, json={"question": "Which incidents are unassigned?"}).json()
    assert body["engine"] == "rule-based" and "could not reach" in body["notice"]
