"""Blackbox HTTP tests: equivalence classes and boundary values for the public API."""
import uuid

import httpx
import pytest

INCIDENTS = "/api/incidents/"


# ---------------------------------------------------------------- availability & authentication

def test_health(anon):
    r = anon.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


@pytest.mark.parametrize("path", [INCIDENTS, "/api/auth/me", "/api/soc/overview", "/api/noc/overview",
                                  "/api/devsecops/overview", "/api/dashboard/overview", "/api/audit/"])
def test_protected_endpoints_reject_anonymous(anon, path):
    assert anon.get(path).status_code == 401


@pytest.mark.parametrize("header", ["Bearer not-a-jwt", "Bearer", "Basic YWRtaW46YWRtaW4=",
                                    "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbkBleGFtcGxlLmNvbSJ9."])
def test_invalid_credentials_in_header_are_rejected(anon, header):
    assert anon.get("/api/auth/me", headers={"Authorization": header}).status_code == 401


def test_forged_session_cookie_is_rejected(base_url):
    with httpx.Client(base_url=base_url, cookies={"aegis_session": "forged.value.here"}) as c:
        assert c.get("/api/auth/me").status_code == 401


def test_wrong_password_gives_401_without_detail_leak(anon, admin_creds):
    r = anon.post("/api/auth/login", data={"username": admin_creds[0], "password": "definitely-wrong"})
    assert r.status_code == 401
    assert "hash" not in r.text.lower() and "traceback" not in r.text.lower()


def test_me_returns_profile_and_csrf(api, admin_creds):
    me = api.get("/api/auth/me").json()
    assert me["email"] == admin_creds[0] and me["role"] == "admin"
    assert me["csrf_token"] and "hashed_password" not in me


# ---------------------------------------------------------------- cookie session + CSRF

def test_cookie_session_requires_csrf_for_writes(base_url, admin_creds):
    with httpx.Client(base_url=base_url, timeout=30) as browser:
        r = browser.post("/api/auth/login", data={"username": admin_creds[0], "password": admin_creds[1]})
        assert r.status_code == 200
        set_cookie = r.headers.get("set-cookie", "").lower()
        assert "aegis_session=" in set_cookie and "httponly" in set_cookie and "samesite=lax" in set_cookie
        csrf = r.json()["csrf_token"]

        assert browser.get("/api/auth/me").status_code == 200  # reads need no CSRF token
        body = {"title": f"bb csrf {uuid.uuid4().hex[:6]}"}
        assert browser.post(INCIDENTS, json=body).status_code == 403
        assert browser.post(INCIDENTS, json=body, headers={"X-CSRF-Token": "wrong"}).status_code == 403
        created = browser.post(INCIDENTS, json=body, headers={"X-CSRF-Token": csrf})
        assert created.status_code == 201
        assert browser.delete(f"{INCIDENTS}{created.json()['id']}", headers={"X-CSRF-Token": csrf}).status_code == 204

        assert browser.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
        assert browser.get("/api/auth/me").status_code == 401


# ---------------------------------------------------------------- incidents: paging boundaries

@pytest.mark.parametrize("limit,ok", [(0, False), (1, True), (200, True), (201, False), (-1, False)])
def test_incident_page_size_bounds(api, limit, ok):
    r = api.get(INCIDENTS, params={"limit": limit})
    assert r.status_code == (200 if ok else 422)
    if ok:
        page = r.json()
        assert set(page) >= {"items", "total", "limit", "offset"}
        assert len(page["items"]) <= limit and page["limit"] == limit


@pytest.mark.parametrize("offset,ok", [(-1, False), (0, True)])
def test_incident_offset_bounds(api, offset, ok):
    assert api.get(INCIDENTS, params={"offset": offset}).status_code == (200 if ok else 422)


def test_pages_do_not_overlap_and_cover_total(api):
    first = api.get(INCIDENTS, params={"limit": 5, "offset": 0}).json()
    second = api.get(INCIDENTS, params={"limit": 5, "offset": 5}).json()
    assert not {i["id"] for i in first["items"]} & {i["id"] for i in second["items"]}
    beyond = api.get(INCIDENTS, params={"limit": 5, "offset": first["total"]}).json()
    assert beyond["items"] == [] and beyond["total"] == first["total"]


@pytest.mark.parametrize("value", ["open", "investigating", "resolved"])
def test_status_filter_valid_classes(api, value):
    items = api.get(INCIDENTS, params={"status": value, "limit": 200}).json()["items"]
    assert all(i["status"] == value for i in items)


def test_status_filter_invalid_class(api):
    assert api.get(INCIDENTS, params={"status": "closed"}).status_code == 422


# ---------------------------------------------------------------- incidents: input boundaries

@pytest.mark.parametrize("title,ok", [("", False), ("x", True), ("t" * 200, True), ("t" * 201, False)])
def test_incident_title_length(api, title, ok):
    r = api.post(INCIDENTS, json={"title": title})
    assert r.status_code == (201 if ok else 422)
    if ok:
        assert api.delete(f"{INCIDENTS}{r.json()['id']}").status_code == 204


@pytest.mark.parametrize("severity,ok", [("critical", True), ("low", True), ("urgent", False), ("", False)])
def test_incident_severity_classes(api, severity, ok):
    r = api.post(INCIDENTS, json={"title": "bb severity", "severity": severity})
    assert r.status_code == (201 if ok else 422)
    if ok:
        api.delete(f"{INCIDENTS}{r.json()['id']}")


def test_incident_lifecycle_and_audit_trail(api):
    inc = api.post(INCIDENTS, json={"title": "bb lifecycle", "severity": "high"}).json()
    r = api.patch(f"{INCIDENTS}{inc['id']}", json={"status": "resolved"})
    assert r.status_code == 200 and r.json()["status"] == "resolved"
    assert api.patch(f"{INCIDENTS}{inc['id']}", json={"status": "bogus"}).status_code == 422
    assert api.delete(f"{INCIDENTS}{inc['id']}").status_code == 204
    assert api.delete(f"{INCIDENTS}{inc['id']}").status_code == 404

    entries = api.get("/api/audit/", params={"limit": 20}).json()["items"]
    mine = [e for e in entries if e["target_id"] == inc["id"]]
    assert {e["action"] for e in mine} >= {"incident.created", "incident.updated", "incident.deleted"}


def test_unknown_incident_ids(api):
    assert api.patch(f"{INCIDENTS}{uuid.uuid4()}", json={"status": "resolved"}).status_code == 404
    assert api.delete(f"{INCIDENTS}{uuid.uuid4()}").status_code == 404
    assert api.patch(f"{INCIDENTS}not-a-uuid", json={"status": "resolved"}).status_code == 422


# ---------------------------------------------------------------- role-based access

def test_new_account_is_least_privileged(base_url, analyst):
    with httpx.Client(base_url=base_url, headers={"Authorization": f"Bearer {analyst['token']}"}, timeout=30) as c:
        assert c.get("/api/auth/me").json()["role"] == "soc_analyst"
        assert c.get(INCIDENTS).status_code == 200
        assert c.get("/api/audit/").status_code == 403
        assert c.get("/api/users/").status_code in (200, 403)
        assert c.post("/api/noc/targets", json={"name": "x", "host": "example.com", "port": 443}).status_code == 403
        inc = c.post(INCIDENTS, json={"title": "bb analyst"}).json()
        assert c.delete(f"{INCIDENTS}{inc['id']}").status_code == 403


def test_privilege_escalation_via_body_is_ignored(base_url):
    email = f"bb-esc-{uuid.uuid4().hex[:8]}@example.com"
    r = httpx.post(f"{base_url}/api/auth/register",
                   json={"email": email, "password": "blackbox-pass-123", "full_name": "Esc", "role": "admin"})
    assert r.status_code in (201, 422)
    if r.status_code == 201:
        assert r.json()["role"] == "soc_analyst"


# ---------------------------------------------------------------- SOC ingest API

def _event(**over):
    e = {"event_type": "edr.process_blocked", "source": "blackbox-test", "severity": "low", "message": "bb event"}
    e.update(over)
    return e


def test_ingest_requires_key(anon):
    assert anon.post("/api/soc/events", json=[_event()]).status_code == 401
    assert anon.post("/api/soc/events", json=[_event()], headers={"X-API-Key": "wrong"}).status_code == 401


def test_ingest_key_checked_before_schema_validation(anon):
    # A wrong key must not learn the event schema from validation errors.
    r = anon.post("/api/soc/events", json=[{"bogus": 1}], headers={"X-API-Key": "wrong"})
    assert r.status_code == 401 and "event_type" not in r.text


@pytest.mark.parametrize("count,ok", [(0, False), (1, True), (100, True), (101, False)])
def test_ingest_batch_size(anon, ingest_key, count, ok):
    r = anon.post("/api/soc/events", json=[_event() for _ in range(count)], headers={"X-API-Key": ingest_key})
    assert r.status_code == (202 if ok else 422)
    if ok:
        assert r.json()["accepted"] == count


@pytest.mark.parametrize("field,value", [
    ("event_type", "Has Spaces"), ("severity", "extreme"), ("src_ip", "999.1.1.1"),
    ("technique", "1059"), ("technique", "T10"), ("message", ""), ("unexpected", "x"),
])
def test_ingest_rejects_invalid_fields(anon, ingest_key, field, value):
    r = anon.post("/api/soc/events", json=[_event(**{field: value})], headers={"X-API-Key": ingest_key})
    assert r.status_code == 422


def test_high_severity_ingest_raises_alert_visible_in_soc(anon, api, ingest_key):
    marker = uuid.uuid4().hex[:8]
    r = anon.post("/api/soc/events", headers={"X-API-Key": ingest_key}, json=[
        _event(severity="high", message=f"bb high {marker}", technique="T1059.001", src_ip="192.0.2.77")])
    assert r.status_code == 202 and len(r.json()["alerts"]) >= 1
    soc = api.get("/api/soc/overview").json()
    alert = next(a for a in soc["alerts"] if marker in a["text"])
    assert alert["technique"] == "T1059.001" and alert["status"] == "open"
    acked = api.patch(f"/api/soc/alerts/{alert['id']}", json={"status": "acknowledged"})
    assert acked.status_code == 200 and acked.json()["status"] == "acknowledged"
    assert api.patch(f"/api/soc/alerts/{alert['id']}", json={"status": "deleted"}).status_code == 422


# ---------------------------------------------------------------- NOC targets

@pytest.mark.parametrize("port,ok", [(0, False), (1, True), (65535, True), (65536, False)])
def test_noc_target_port_bounds(api, port, ok):
    name = f"bb-port-{port}-{uuid.uuid4().hex[:6]}"
    r = api.post("/api/noc/targets", json={"name": name, "host": "127.0.0.1", "port": port, "zone": "local"})
    assert r.status_code == (201 if ok else 422), r.text
    if ok:
        assert r.json()["status"] in ("up", "degraded", "down")
        assert api.delete(f"/api/noc/targets/{r.json()['id']}").status_code == 204


@pytest.mark.parametrize("host", ["bad host!", "-leading.example.com", "a" * 254, ""])
def test_noc_target_rejects_bad_hosts(api, host):
    r = api.post("/api/noc/targets", json={"name": "bb-bad", "host": host, "port": 443})
    assert r.status_code == 422


def test_noc_overview_shape(api):
    d = api.get("/api/noc/overview").json()
    assert d["stats"]["targets_total"] == len(d["targets"]) > 0
    assert 0 <= d["host"]["cpu"] <= 100 and 0 <= d["host"]["memory"] <= 100
    assert d["simulated"] is False


# ---------------------------------------------------------------- data provenance labels

@pytest.mark.parametrize("path,simulated", [
    ("/api/dashboard/overview", False), ("/api/soc/overview", False), ("/api/devsecops/overview", False),
    ("/api/twin/topology", False), ("/api/cloud/overview", True),
])
def test_simulated_flag_is_honest(api, path, simulated):
    assert api.get(path).json()["simulated"] is simulated


def test_dashboard_kpis_are_bounded(api):
    for k in api.get("/api/dashboard/overview").json()["kpis"]:
        assert k["value"] is None or 0 <= k["value"] <= 100, k


# ---------------------------------------------------------------- copilot

@pytest.mark.parametrize("question,ok", [("", False), ("x" * 501, False), ("How many open incidents?", True)])
def test_copilot_question_bounds(api, question, ok):
    r = api.post("/api/copilot/ask", json={"question": question})
    assert r.status_code == (200 if ok else 422)
    if ok:
        body = r.json()
        assert body["engine"] in ("claude", "rule-based") and body["answer"]


# ---------------------------------------------------------------- hardening

def test_cors_rejects_unknown_origin(anon):
    r = anon.options("/api/incidents/", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"


def test_sql_injection_in_filters_is_inert(api):
    r = api.get(INCIDENTS, params={"status": "open' OR '1'='1"})
    assert r.status_code == 422
    r = api.get("/api/audit/", params={"action": "x' OR 1=1 --"})
    assert r.status_code == 200 and r.json()["total"] == 0
