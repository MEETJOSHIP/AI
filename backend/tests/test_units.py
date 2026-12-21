"""White-box unit tests: detection rules, scanners, NOC checks, CSRF, copilot loop, scoring, migrations."""
import json
import socket
import subprocess
from datetime import timedelta
from types import SimpleNamespace

import jwt
import pytest
import sqlalchemy as sa
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext

from backend import auth, models, schemas
from backend.database import Base, engine
from backend.migrate import alembic_config
from backend.services import copilot_ai, detection, devsecops, noc, overview
from backend.services.timeutil import as_utc, utcnow
from backend.tests.conftest import REAL_TCP_CHECK, fake_tcp_check


@pytest.fixture()
def fresh_db(client, db):
    """An empty schema (via the client fixture) and a session."""
    return db


# =============================================================== detection rules

def _fail(db, n, *, ip="203.0.113.9", user="victim@example.com", start=None, step=timedelta(seconds=30)):
    start = start or utcnow() - timedelta(minutes=5)
    alerts = []
    for i in range(n):
        _, a = detection.record_event(db, detection.LOGIN_FAILED, src_ip=ip, username=user, at=start + i * step)
        alerts += a
    return alerts


def test_brute_force_threshold_boundary(fresh_db):
    assert _fail(fresh_db, detection.BRUTE_FORCE_THRESHOLD - 1) == []
    alerts = _fail(fresh_db, 1, start=utcnow())
    assert {a.rule for a in alerts} == {"brute_force_ip", "brute_force_account"}
    assert all(a.technique == "T1110" and a.severity == models.Severity.high for a in alerts)


def test_brute_force_ignores_failures_outside_window(fresh_db):
    old = utcnow() - detection.WINDOW - timedelta(minutes=5)
    _fail(fresh_db, 4, start=old)
    assert _fail(fresh_db, 4, start=utcnow() - timedelta(minutes=2)) == []


def test_repeats_update_one_open_alert(fresh_db):
    _fail(fresh_db, 8)
    alerts = fresh_db.query(models.Alert).filter_by(rule="brute_force_ip").all()
    assert len(alerts) == 1
    assert alerts[0].event_count == 4  # failures 5..8 hit the same alert
    assert "8 failed logins" in alerts[0].title


def test_acknowledged_alert_is_not_reopened_by_new_activity(fresh_db):
    _fail(fresh_db, 5)
    alert = fresh_db.query(models.Alert).filter_by(rule="brute_force_ip").one()
    alert.status = models.AlertStatus.acknowledged
    fresh_db.commit()
    _fail(fresh_db, 1, start=utcnow())
    assert fresh_db.query(models.Alert).filter_by(rule="brute_force_ip").count() == 2


def test_dedup_window_expiry_creates_new_alert(fresh_db):
    _fail(fresh_db, 5, start=utcnow() - timedelta(hours=2))
    _fail(fresh_db, 5, start=utcnow() - timedelta(minutes=4))
    assert fresh_db.query(models.Alert).filter_by(rule="brute_force_ip").count() == 2


@pytest.mark.parametrize("failures,expected", [(2, False), (3, True)])
def test_login_after_failures_threshold(fresh_db, failures, expected):
    _fail(fresh_db, failures, ip="198.51.100.1", user="sam@example.com")
    _, alerts = detection.record_event(fresh_db, detection.LOGIN_SUCCEEDED, src_ip="198.51.100.1", username="sam@example.com")
    hit = [a for a in alerts if a.rule == "login_after_failures"]
    assert bool(hit) is expected
    if hit:
        assert hit[0].severity == models.Severity.critical and hit[0].technique == "T1078"


def test_admin_grant_rule_only_for_admin(fresh_db):
    _, a = detection.record_event(fresh_db, detection.ROLE_CHANGED, username="x@example.com", detail={"new_role": "manager"})
    assert a == []
    _, a = detection.record_event(fresh_db, detection.ROLE_CHANGED, username="x@example.com",
                                  detail={"new_role": "admin", "changed_by": "boss@example.com"})
    assert len(a) == 1 and a[0].technique == "T1098" and "boss@example.com" in a[0].title


@pytest.mark.parametrize("severity,raises", [("low", False), ("medium", False), ("high", True), ("critical", True)])
def test_external_events_alert_on_high_and_critical(fresh_db, severity, raises):
    _, a = detection.record_event(fresh_db, "ingest.edr.x", source="edr", severity=severity, message="m", technique="T1059")
    assert bool(a) is raises


def test_external_dedup_escalates_severity(fresh_db):
    detection.record_event(fresh_db, "ingest.ids.c2", source="ids", severity="high", message="beacon", src_ip="10.0.0.9")
    detection.record_event(fresh_db, "ingest.ids.c2", source="ids", severity="critical", message="beacon", src_ip="10.0.0.9")
    alert = fresh_db.query(models.Alert).one()
    assert alert.event_count == 2 and alert.severity == models.Severity.critical


def test_rules_use_event_time_not_wall_clock(fresh_db):
    """Replaying old history must produce the same alerts as live traffic."""
    _fail(fresh_db, 5, start=utcnow() - timedelta(days=3))
    alert = fresh_db.query(models.Alert).filter_by(rule="brute_force_ip").one()
    assert as_utc(alert.created_at) < utcnow() - timedelta(days=2)


# =============================================================== DevSecOps: manifests & OSV

def test_parse_requirements():
    text = """
    # comment
    fastapi==0.115.0
    uvicorn[standard]==0.30.6  # inline comment
    Django==4.2.1 ; python_version >= "3.8"
    requests>=2.0
    -r other.txt
    """
    assert devsecops.parse_requirements(text) == [
        {"ecosystem": "PyPI", "name": "fastapi", "version": "0.115.0"},
        {"ecosystem": "PyPI", "name": "uvicorn", "version": "0.30.6"},
        {"ecosystem": "PyPI", "name": "django", "version": "4.2.1"},
    ]


def test_parse_package_lock():
    lock = {"packages": {
        "": {"name": "app", "version": "1.0.0"},
        "node_modules/react": {"version": "19.2.7"},
        "node_modules/@scope/pkg": {"version": "1.2.3", "dev": True},
        "node_modules/a/node_modules/react": {"version": "19.2.7"},  # duplicate
        "node_modules/linked": {"version": "1.0.0", "link": True},
        "node_modules/noversion": {},
    }}
    pkgs = devsecops.parse_package_lock(json.dumps(lock))
    assert pkgs == [
        {"ecosystem": "npm", "name": "react", "version": "19.2.7", "dev": False},
        {"ecosystem": "npm", "name": "@scope/pkg", "version": "1.2.3", "dev": True},
    ]


def test_real_manifests_parse():
    packages, manifests = devsecops.collect_packages()
    assert manifests == ["backend/requirements.txt", "aegis-dashboard/package-lock.json"]
    assert any(p["name"] == "fastapi" for p in packages) and any(p["name"] == "react" for p in packages)


class FakeOSV:
    def __init__(self):
        self.detail_calls = []

    def __call__(self, url, body=None):
        if url == devsecops.OSV_BATCH_URL:
            results = []
            for q in body["queries"]:
                name = q["package"]["name"]
                results.append({"vulns": [{"id": "GHSA-aaaa"}, {"id": "PYSEC-old"}]} if name == "jinja2"
                               else {"vulns": [{"id": "GHSA-aaaa"}]} if name == "jinja2-fork"
                               else {"vulns": [{"id": "GHSA-crit"}]} if name == "lodash" else {})
            return {"results": results}
        vid = url.rsplit("/", 1)[1]
        self.detail_calls.append(vid)
        return {
            "GHSA-aaaa": {"id": "GHSA-aaaa", "aliases": ["CVE-2024-1", "GHSA-x"], "summary": "XSS",
                          "database_specific": {"severity": "MODERATE"},
                          "affected": [{"package": {"ecosystem": "PyPI", "name": "Jinja2"},
                                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.1.5"}]}]}]},
            "PYSEC-old": {"id": "PYSEC-old", "withdrawn": "2024-01-01T00:00:00Z"},
            "GHSA-crit": {"id": "GHSA-crit", "details": "Prototype pollution", "database_specific": {"severity": "CRITICAL"}},
        }[vid]


def test_osv_scan_maps_severity_fix_and_skips_withdrawn():
    fake = FakeOSV()
    pkgs = [{"ecosystem": "PyPI", "name": "jinja2", "version": "3.1.4"},
            {"ecosystem": "PyPI", "name": "jinja2-fork", "version": "1.0"},
            {"ecosystem": "npm", "name": "lodash", "version": "4.17.20"},
            {"ecosystem": "npm", "name": "safe", "version": "1.0.0"}]
    findings = devsecops.osv_scan(pkgs, fake)
    assert [(f["id"], f["package"], f["severity"]) for f in findings] == [
        ("GHSA-crit", "lodash", "critical"), ("GHSA-aaaa", "jinja2", "medium"), ("GHSA-aaaa", "jinja2-fork", "medium")]
    jinja = findings[1]
    assert jinja["fixed_in"] == ["3.1.5"] and jinja["aliases"] == ["CVE-2024-1"]
    assert findings[2]["fixed_in"] == []  # the fix range is for a different package
    assert findings[0]["summary"] == "Prototype pollution"
    assert sorted(fake.detail_calls) == ["GHSA-aaaa", "GHSA-crit", "PYSEC-old"]  # each id fetched once


def test_osv_severity_unknown_when_unrated():
    assert devsecops.osv_severity({"id": "X"}) == "unknown"
    assert devsecops.osv_severity({"affected": [{"ecosystem_specific": {"severity": "HIGH"}}]}) == "high"


def test_scan_with_fake_osv_completes(fresh_db):
    run = devsecops.run_scan(fresh_db, None, fetch=FakeOSV())
    assert run.status == "completed" and run.error is None
    assert set(run.result["vulnerability_totals"]) == set(devsecops.SEVERITY_KEYS)


# =============================================================== DevSecOps: secrets

FAKE_AWS = "AKIA" + "Q" * 16
FAKE_GH = "ghp_" + "a1" * 18
FAKE_ANT = "sk-ant-" + "api03-" + "Zq9" * 10


@pytest.mark.parametrize("line,rule", [
    (f'key = "{FAKE_AWS}"', "aws_access_key"),
    ("-----BEGIN RSA PRIVATE KEY-----", "private_key"),
    (f"token: {FAKE_GH}", "github_token"),
    (f"ANTHROPIC={FAKE_ANT}", "anthropic_api_key"),
    ("url = 'postgresql://app:Sup3rS3cret@db:5432/x'", "db_url_with_password"),
    ('"password": "hunter2hunter2"', "hardcoded_credential"),
    ("DB_PASSWORD=pr0dPassw0rd!", "env_credential"),
])
def test_secret_rules_detect(line, rule):
    findings = devsecops.scan_text_for_secrets("f.txt", line)
    assert [f["rule"] for f in findings] == [rule]


@pytest.mark.parametrize("line", [
    "JWT_SECRET_KEY=replace-with-a-long-random-string",
    'password = "your-password-here"',
    "DATABASE_URL=postgresql://aegis:aegis@localhost:5433/aegisdb",  # 5-char password: below threshold
    f'aws = "{FAKE_AWS}"  # aegis: allow-secret',
    "password = os.getenv('DB_PASSWORD')",
    'API_KEY="${API_KEY}"',
])
def test_secret_rules_ignore_placeholders_and_pragma(line):
    assert devsecops.scan_text_for_secrets("f.txt", line) == []


def test_secret_preview_never_leaks_value():
    finding = devsecops.scan_text_for_secrets("f.py", f'GITHUB = "{FAKE_GH}"')[0]
    assert FAKE_GH not in finding["preview"] and finding["preview"].startswith("ghp_")
    assert finding["line"] == 1


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_secret_scan_only_reads_tracked_files_and_honours_ignore(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "app.py").write_text(f'TOKEN = "{FAKE_GH}"\n', encoding="utf-8")
    (tmp_path / "fixtures").mkdir()
    (tmp_path / "fixtures" / "t.py").write_text('password = "fixture-pass-1"\n', encoding="utf-8")
    (tmp_path / "untracked.env").write_text(f"KEY={FAKE_AWS}\n", encoding="utf-8")
    (tmp_path / "blob.bin").write_bytes(b"\0\0" + FAKE_AWS.encode())
    (tmp_path / ".secretsignore").write_text("# test\nfixtures/*\n", encoding="utf-8")
    _git(tmp_path, "add", "app.py", "fixtures/t.py", "blob.bin", ".secretsignore")

    findings, scanned = devsecops.secret_scan(tmp_path)
    assert [(f["file"], f["rule"]) for f in findings] == [("app.py", "github_token")]
    assert scanned == 2  # app.py + .secretsignore (binary skipped, fixture ignored, untracked never read)


def test_git_info_on_this_repo():
    info = devsecops.git_info()
    assert info["available"] and info["branch"]
    assert all(len(c["hash"]) == 40 for c in info["commits"])


def test_git_info_outside_a_repo(tmp_path):
    assert devsecops.git_info(tmp_path)["available"] is False


# =============================================================== NOC

def test_tcp_check_against_local_socket():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]
    try:
        status, latency, error = REAL_TCP_CHECK("127.0.0.1", port, timeout=2)
        assert status == "up" and latency is not None and latency >= 0 and error is None
    finally:
        server.close()
    status, latency, error = REAL_TCP_CHECK("127.0.0.1", port, timeout=1)  # now closed
    assert status == "down" and latency is None and error


@pytest.mark.skipif(not socket.has_ipv6, reason="no IPv6 on this host")
def test_tcp_check_localhost_reaches_ipv6_only_listener():
    # Regression: Vite listens on [::1] only, so a check against 127.0.0.1 reported it down.
    try:
        server = socket.socket(socket.AF_INET6)
        server.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    server.listen(1)
    port = server.getsockname()[1]
    try:
        assert REAL_TCP_CHECK("localhost", port, timeout=2)[0] == "up"
    finally:
        server.close()
    assert ("Dashboard dev server", "localhost", 5173, "local", "web") in noc.default_targets()


def test_tcp_check_tries_all_addresses_at_once(monkeypatch):
    """A refused address must not delay a working one (Windows takes ~1s to refuse ::1)."""
    import time as _time

    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("::1", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port))]

    class Conn:
        def close(self):
            pass

    def fake_connect(address, timeout=None):
        if address[0] == "::1":
            _time.sleep(1.0)
            raise ConnectionRefusedError(10061, "refused")
        return Conn()

    monkeypatch.setattr(noc.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(noc.socket, "create_connection", fake_connect)
    start = _time.perf_counter()
    status, latency, error = REAL_TCP_CHECK("localhost", 8000, timeout=2)
    assert status == "up" and error is None
    assert _time.perf_counter() - start < 0.5


def test_tcp_check_all_addresses_refused(monkeypatch):
    monkeypatch.setattr(noc.socket, "getaddrinfo", lambda host, port, type=0: [
        (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("::1", port, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", port))])

    def refuse(address, timeout=None):
        raise ConnectionRefusedError(10061, "No connection could be made")

    monkeypatch.setattr(noc.socket, "create_connection", refuse)
    status, latency, error = REAL_TCP_CHECK("localhost", 9, timeout=1)
    assert status == "down" and latency is None and "No connection" in error


def test_tcp_check_unknown_host_is_down():
    status, _, error = REAL_TCP_CHECK("no-such-host.invalid", 443, timeout=1)
    assert status == "down" and error


def test_tcp_check_marks_slow_as_degraded(monkeypatch):
    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def close(self):
            pass

    ticks = iter([0.0, (noc.DEGRADED_LATENCY_MS + 50) / 1000])
    monkeypatch.setattr(noc.socket, "create_connection", lambda *a, **k: Conn())
    monkeypatch.setattr(noc, "_clock", lambda: next(ticks))
    status, latency, _ = REAL_TCP_CHECK("192.0.2.10", 443)  # IP literal: no DNS lookup
    assert status == "degraded" and latency == noc.DEGRADED_LATENCY_MS + 50


def test_throughput_series_math_and_counter_reset(monkeypatch):
    monkeypatch.setattr(noc, "_samples", __import__("collections").deque(
        [(100.0, 0, 0), (110.0, 10_000, 20_000), (120.0, 5, 5), (130.0, 1_005, 2_005)]))
    series = noc.throughput_series()
    assert len(series) == 2  # the reset between 110s and 120s is dropped
    assert series[0]["outbound_kbps"] == 8.0 and series[0]["inbound_kbps"] == 16.0  # bytes*8/1000/10s
    assert series[1]["outbound_kbps"] == 0.8


def test_refresh_checks_respects_ttl(fresh_db, monkeypatch):
    calls = []
    monkeypatch.setattr(noc, "tcp_check", lambda h, p: calls.append((h, p)) or fake_tcp_check(h, p))
    noc.ensure_default_targets(fresh_db)
    n = fresh_db.query(models.MonitoredTarget).count()
    noc.refresh_checks(fresh_db)
    noc.refresh_checks(fresh_db)  # within TTL: no new checks
    assert len(calls) == n
    noc.refresh_checks(fresh_db, force=True)
    assert len(calls) == 2 * n


def test_default_targets_include_database_from_url(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db.internal:6543/x")
    assert ("Database", "db.internal", 6543, "local", "database") in noc.default_targets()
    monkeypatch.setenv("DATABASE_URL", "sqlite:///x.db")
    assert all(t[0] != "Database" for t in noc.default_targets())


def test_ensure_default_targets_is_idempotent(fresh_db):
    noc.ensure_default_targets(fresh_db)
    first = fresh_db.query(models.MonitoredTarget).count()
    noc.ensure_default_targets(fresh_db)
    assert fresh_db.query(models.MonitoredTarget).count() == first


# =============================================================== auth internals

@pytest.mark.parametrize("sent,expected,ok", [
    ("abc", "abc", True), ("abc", "abd", False), ("", "abc", False), (None, "abc", False),
    ("abc", None, False), ("é", "é", True), ("é", "e", False),
])
def test_csrf_matches(sent, expected, ok):
    assert auth.csrf_matches(sent, expected) is ok


def test_tokens_carry_unique_csrf_and_expire():
    t1, t2 = auth.create_access_token({"sub": "a@example.com"}), auth.create_access_token({"sub": "a@example.com"})
    c1, c2 = auth.decode_token(t1)["csrf"], auth.decode_token(t2)["csrf"]
    assert c1 != c2 and len(c1) >= 32
    expired = auth.create_access_token({"sub": "a@example.com"}, timedelta(seconds=-1))
    with pytest.raises(jwt.ExpiredSignatureError):
        auth.decode_token(expired)


def test_token_signed_with_other_key_rejected():
    forged = jwt.encode({"sub": "admin@example.com", "csrf": "x"}, "another-key-entirely-0123456789-abcdef", algorithm="HS256")
    with pytest.raises(jwt.InvalidSignatureError):
        auth.decode_token(forged)


def test_password_hashing():
    h = auth.hash_password("correct horse")
    assert auth.verify_password("correct horse", h) and not auth.verify_password("wrong", h)
    assert auth.verify_password("x", "not-a-bcrypt-hash") is False


# =============================================================== schemas

def test_target_host_normalisation():
    assert schemas.TargetCreate(name="a", host=" Example.COM ", port=1).host == "example.com"
    assert schemas.TargetCreate(name="a", host="2001:0db8::0001", port=1).host == "2001:db8::1"


def test_ingest_ip_normalisation():
    assert schemas.IngestEvent(event_type="x", source="s", message="m", src_ip=" 10.0.0.1 ").src_ip == "10.0.0.1"
    assert schemas.IngestEvent(event_type="x", source="s", message="m", src_ip="2001:DB8::1").src_ip == "2001:db8::1"


# =============================================================== copilot (Claude engine)

def _resp(stop_reason, *content):
    return SimpleNamespace(stop_reason=stop_reason, content=list(content))


def _text(t):
    return SimpleNamespace(type="text", text=t)


def _tool(name, input, id="tu_1"):
    return SimpleNamespace(type="tool_use", id=id, name=name, input=input)


class FakeClient:
    def __init__(self, *responses):
        self.responses, self.requests = list(responses), []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.requests.append(json.loads(json.dumps(kw, default=lambda o: o.__dict__)))
        return self.responses.pop(0)


@pytest.fixture()
def ann(fresh_db):
    user = models.User(email="ann@example.com", full_name="Ann", hashed_password="x", role=models.Role.soc_analyst)
    fresh_db.add(user)
    fresh_db.commit()
    return user


def test_copilot_request_shape(fresh_db, ann):
    fake = FakeClient(_resp("end_turn", _text("hi")))
    assert copilot_ai.ask("hello", fresh_db, ann, client=fake) == "hi"
    req = fake.requests[0]
    assert req["model"] == "claude-opus-5-5"
    assert req["thinking"] == {"type": "adaptive"} and req["output_config"] == {"effort": "low"}
    assert req["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in req["betas"]
    assert all(t["strict"] is True and t["input_schema"]["additionalProperties"] is False for t in req["tools"])
    assert {t["name"] for t in req["tools"]} == set(copilot_ai.TOOLS)


def test_copilot_parallel_tool_calls_return_in_one_message(fresh_db, ann):
    fake = FakeClient(
        _resp("tool_use", _tool("get_incident_stats", {}, "a"), _tool("get_soc_status", {}, "b")),
        _resp("end_turn", _text("done")),
    )
    copilot_ai.ask("q", fresh_db, ann, client=fake)
    results = fake.requests[1]["messages"][-1]["content"]
    assert [r["tool_use_id"] for r in results] == ["a", "b"] and not any(r["is_error"] for r in results)


def test_copilot_tool_errors_are_reported_not_raised(fresh_db, ann):
    assert copilot_ai.run_tool("rm_rf", {}, fresh_db, ann) == ("Unknown tool: rm_rf", True)
    assert copilot_ai.run_tool("list_incidents", "not a dict", fresh_db, ann)[1] is True
    content, is_error = copilot_ai.run_tool("list_incidents", {"bogus_arg": 1, "status": "any", "severity": "any",
                                                              "assignee": "anyone", "limit": "x"}, fresh_db, ann)
    assert is_error and "Invalid input" in content


def test_copilot_tool_limit_is_clamped(fresh_db, ann):
    for i in range(30):
        fresh_db.add(models.Incident(title=f"i{i}"))
    fresh_db.commit()
    content, _ = copilot_ai.run_tool("list_incidents", {"status": "any", "severity": "any", "assignee": "anyone",
                                                        "limit": 999}, fresh_db, ann)
    data = json.loads(content)
    assert data["total_matching"] == 30 and len(data["incidents"]) == 20


def test_copilot_truncates_large_tool_results(fresh_db, ann, monkeypatch):
    monkeypatch.setitem(copilot_ai.TOOLS, "get_incident_stats", lambda db, user: {"blob": "x" * 50_000})
    content, _ = copilot_ai.run_tool("get_incident_stats", {}, fresh_db, ann)
    assert len(content) < copilot_ai.MAX_TOOL_RESULT_CHARS + 50 and content.endswith('(truncated)"')


def test_copilot_stop_reasons(fresh_db, ann):
    assert copilot_ai.ask("q", fresh_db, ann, client=FakeClient(_resp("refusal"))) == "I can't help with that request."
    assert copilot_ai.ask("q", fresh_db, ann, client=FakeClient(_resp("max_tokens", _text("partial")))).endswith("(Answer cut off.)")
    paused = FakeClient(_resp("pause_turn", _text("…")), _resp("end_turn", _text("resumed")))
    assert copilot_ai.ask("q", fresh_db, ann, client=paused) == "resumed"
    with pytest.raises(copilot_ai.CopilotUnavailable):
        copilot_ai.ask("q", fresh_db, ann, client=FakeClient(_resp("end_turn")))  # no text at all


def test_copilot_gives_up_after_max_rounds(fresh_db, ann):
    loops = [_resp("tool_use", _tool("get_incident_stats", {}, f"t{i}")) for i in range(copilot_ai.MAX_TOOL_ROUNDS)]
    with pytest.raises(copilot_ai.CopilotUnavailable, match="too many"):
        copilot_ai.ask("q", fresh_db, ann, client=FakeClient(*loops))


@pytest.mark.parametrize("engine,key,expected", [
    ("rules", "k", False), ("claude", None, True), ("auto", None, False), ("auto", "k", True), ("AUTO", "k", True),
])
def test_copilot_enabled_modes(monkeypatch, engine, key, expected):
    monkeypatch.setenv("COPILOT_ENGINE", engine)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    if key:
        monkeypatch.setenv("ANTHROPIC_API_KEY", key)
    else:
        monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert copilot_ai.enabled() is expected


# =============================================================== scoring

def _state(incidents=None, alerts=None, vulns=None, secrets=0):
    zero = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    return {"incidents": {**zero, **(incidents or {})}, "alerts": {**zero, **(alerts or {})},
            "devsecops": {"vulnerability_totals": {**zero, "unknown": 0, **(vulns or {})},
                          "stats": {"secrets_found": secrets}}}


@pytest.mark.parametrize("kwargs,score", [
    ({}, 100),
    ({"incidents": {"critical": 1}}, 85),
    ({"incidents": {"high": 2}, "alerts": {"critical": 1}}, 80),
    ({"vulns": {"critical": 1, "high": 1}, "secrets": 1}, 82),
    ({"incidents": {"critical": 10}}, 0),  # clamped
])
def test_security_score_weights(kwargs, score):
    assert overview.security_score(_state(**kwargs)) == score


# =============================================================== migrations

def _reset_schema():
    Base.metadata.drop_all(bind=engine)
    with engine.begin() as conn:
        conn.execute(sa.text("DROP TABLE IF EXISTS alembic_version"))


def test_migrations_match_models_and_round_trip(client):
    _reset_schema()
    cfg = alembic_config()
    command.upgrade(cfg, "head")
    with engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
    command.downgrade(cfg, "base")
    assert set(sa.inspect(engine).get_table_names()) == {"alembic_version"}
    command.upgrade(cfg, "head")
    assert set(Base.metadata.tables) <= set(sa.inspect(engine).get_table_names())
    _reset_schema()
    Base.metadata.create_all(bind=engine)


def test_baseline_adopts_tables_created_before_migrations(client):
    _reset_schema()
    Base.metadata.create_all(bind=engine, tables=[models.User.__table__, models.Incident.__table__])
    with engine.begin() as conn:
        conn.execute(models.User.__table__.insert().values(
            id=__import__("uuid").uuid4(), email="old@example.com", hashed_password="x", full_name="Old", role="admin"))
    command.upgrade(alembic_config(), "head")
    with engine.connect() as conn:
        assert conn.execute(sa.text("SELECT email FROM users")).scalar() == "old@example.com"
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
    _reset_schema()
    Base.metadata.create_all(bind=engine)
