"""Whitebox tests for the management commands (seed, migrate, make-admin) and dashboard recommendations."""
from backend import manage, models
from backend.services import overview


def _no_migrate(monkeypatch):
    # The client fixture already built the schema with create_all.
    monkeypatch.setattr(manage, "upgrade_to_head", lambda: None)


def test_seed_creates_demo_data_and_is_idempotent(client, db, monkeypatch, capsys):
    _no_migrate(monkeypatch)
    monkeypatch.setenv("SEED_PASSWORD", "seed-pass-123")
    assert manage.main(["seed"]) == 0
    first = capsys.readouterr().out
    assert "Created 5 demo user(s)" in first
    assert "value of SEED_PASSWORD" in first

    counts = lambda: (db.query(models.User).count(), db.query(models.Incident).count(),  # noqa: E731
                      db.query(models.SecurityEvent).count(), db.query(models.Alert).count())
    users, incidents, events, alerts = counts()
    assert (users, incidents) == (5, 20)
    assert events > 0 and alerts >= 3
    rules = {a.rule for a in db.query(models.Alert)}
    assert {"brute_force_ip", "login_after_failures"} <= rules

    # The seeded password works through the real login endpoint.
    r = client.post("/api/auth/login", data={"username": "admin@example.com", "password": "seed-pass-123"})
    assert r.status_code == 200
    assert db.query(models.User).filter_by(email="admin@example.com").one().role == models.Role.admin
    db.expire_all()
    users, incidents, events, alerts = counts()  # the login itself recorded an auth.login_succeeded event

    assert manage.main(["seed"]) == 0
    second = capsys.readouterr().out
    assert "already exist" in second and "skipped" in second
    db.expire_all()
    assert counts() == (users, incidents, events, alerts)


def test_seed_without_password_prints_random_one(client, monkeypatch, capsys):
    _no_migrate(monkeypatch)
    monkeypatch.delenv("SEED_PASSWORD", raising=False)
    assert manage.main(["seed"]) == 0
    out = capsys.readouterr().out
    line = next(l for l in out.splitlines() if "shown once" in l)
    password = line.rsplit(": ", 1)[1].strip()
    assert len(password) >= 12
    r = client.post("/api/auth/login", data={"username": "sam.analyst@example.com", "password": password})
    assert r.status_code == 200


def test_make_admin_and_usage(client, monkeypatch, capsys):
    _no_migrate(monkeypatch)
    client.post("/api/auth/register", json={"email": "bob@example.com", "password": "password123", "full_name": "Bob"})
    assert manage.main(["make-admin", "nobody@example.com"]) == 1
    assert manage.main(["make-admin", "bob@example.com"]) == 0
    assert "now an admin" in capsys.readouterr().out
    assert manage.main(["bogus"]) == 2
    calls = []
    monkeypatch.setattr(manage, "upgrade_to_head", lambda: calls.append(1))  # migrate just delegates
    assert manage.main(["migrate"]) == 0 and calls == [1]


def _state(**over):
    state = {
        "incidents": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "alerts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "noc": {"targets": []},
        "devsecops": {"scan": None},
        "unassigned_open": 0,
    }
    state.update(over)
    return state


def test_recommendations_cover_each_signal(client, db):
    db.add(models.Alert(rule="external", title="x", severity=models.Severity.high, source="edr",
                        dedup_key="k1", status=models.AlertStatus.open))
    db.commit()
    scan = {"vulnerabilities": [{"severity": "critical", "package": "lodash", "version": "4.17.0",
                                 "fixed_in": ["4.17.21"], "id": "GHSA-1"}],
            "secrets": [{"file": "config.py", "line": 3}]}
    targets = [{"name": f"t{i}", "status": "down"} for i in range(4)]
    recs = overview.recommendations(_state(
        incidents={"critical": 2}, alerts={"critical": 0, "high": 1},
        noc={"targets": targets}, devsecops={"scan": scan}, unassigned_open=3), db)
    text = " | ".join(recs)
    assert "Triage 2 open critical" in text
    assert "Review 1 open high/critical" in text
    assert "Restore reachability: t0, t1, t2 …" in text
    assert "Upgrade lodash 4.17.0 (fixed in 4.17.21): GHSA-1" in text
    assert len(recs) <= 6


def test_recommendations_quiet_state(client, db):
    recs = overview.recommendations(_state(devsecops={"scan": {"vulnerabilities": [], "secrets": []}}), db)
    assert recs == ["No urgent actions. Keep monitoring."]
