"""SOC detection engine.

Every security event is stored, then run through the detection rules below. A rule that
matches raises an alert; repeats of the same activity (same `dedup_key`) while the alert is
still open and recent update that alert instead of creating a new one.

Rules are evaluated relative to the event's own timestamp, so they behave the same for live
traffic, replayed history (the seed command) and tests.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Optional

from sqlalchemy.orm import Session

from backend import models
from backend.services.timeutil import as_utc, utcnow

WINDOW = timedelta(minutes=10)          # look-back for counting related events
DEDUP_WINDOW = timedelta(minutes=30)    # an open alert absorbs repeats seen within this period
BRUTE_FORCE_THRESHOLD = 5               # failed logins (per IP or per account) inside WINDOW
COMPROMISE_THRESHOLD = 3                # failures before a success that looks like a takeover

SEVERITY_RANK = {models.Severity.low: 0, models.Severity.medium: 1, models.Severity.high: 2, models.Severity.critical: 3}

LOGIN_FAILED = "auth.login_failed"
LOGIN_SUCCEEDED = "auth.login_succeeded"
RATE_LIMITED = "auth.rate_limited"
ROLE_CHANGED = "user.role_changed"
INGEST_PREFIX = "ingest."


@dataclass
class AlertSpec:
    rule: str
    title: str
    severity: models.Severity
    technique: Optional[str]
    dedup_key: str


def _count_since(db: Session, since: datetime, until: datetime, **filters) -> int:
    q = db.query(models.SecurityEvent).filter(
        models.SecurityEvent.created_at >= since, models.SecurityEvent.created_at <= until
    )
    for column, value in filters.items():
        q = q.filter(getattr(models.SecurityEvent, column) == value)
    return q.count()


# --------------------------------------------------------------------------- rules

def rule_brute_force_ip(db: Session, ev: models.SecurityEvent) -> Optional[AlertSpec]:
    if ev.event_type != LOGIN_FAILED or not ev.src_ip:
        return None
    at = as_utc(ev.created_at)
    failures = _count_since(db, at - WINDOW, at, event_type=LOGIN_FAILED, src_ip=ev.src_ip)
    if failures < BRUTE_FORCE_THRESHOLD:
        return None
    return AlertSpec("brute_force_ip", f"Brute force: {failures} failed logins from {ev.src_ip} in 10 min",
                     models.Severity.high, "T1110", f"brute_force_ip:{ev.src_ip}")


def rule_brute_force_account(db: Session, ev: models.SecurityEvent) -> Optional[AlertSpec]:
    if ev.event_type != LOGIN_FAILED or not ev.username:
        return None
    at = as_utc(ev.created_at)
    failures = _count_since(db, at - WINDOW, at, event_type=LOGIN_FAILED, username=ev.username)
    if failures < BRUTE_FORCE_THRESHOLD:
        return None
    return AlertSpec("brute_force_account", f"Repeated failed logins for {ev.username} ({failures} in 10 min)",
                     models.Severity.high, "T1110", f"brute_force_account:{ev.username}")


def rule_login_after_failures(db: Session, ev: models.SecurityEvent) -> Optional[AlertSpec]:
    if ev.event_type != LOGIN_SUCCEEDED or not ev.username:
        return None
    at = as_utc(ev.created_at)
    failures = _count_since(db, at - WINDOW, at, event_type=LOGIN_FAILED, username=ev.username)
    if failures < COMPROMISE_THRESHOLD:
        return None
    return AlertSpec("login_after_failures",
                     f"Successful login for {ev.username} after {failures} failed attempts (possible account takeover)",
                     models.Severity.critical, "T1078", f"login_after_failures:{ev.username}")


def rule_rate_limited(db: Session, ev: models.SecurityEvent) -> Optional[AlertSpec]:
    if ev.event_type != RATE_LIMITED:
        return None
    who = ev.src_ip or "unknown client"
    return AlertSpec("rate_limited", f"Rate limit hit on {ev.detail.get('path', 'auth endpoint')} by {who}",
                     models.Severity.medium, "T1110", f"rate_limited:{who}")


def rule_admin_granted(db: Session, ev: models.SecurityEvent) -> Optional[AlertSpec]:
    if ev.event_type != ROLE_CHANGED or ev.detail.get("new_role") != models.Role.admin.value:
        return None
    return AlertSpec("admin_granted", f"Admin role granted to {ev.username} by {ev.detail.get('changed_by', 'unknown')}",
                     models.Severity.high, "T1098", f"admin_granted:{ev.id}")


def rule_external_high_severity(db: Session, ev: models.SecurityEvent) -> Optional[AlertSpec]:
    if not ev.event_type.startswith(INGEST_PREFIX):
        return None
    if SEVERITY_RANK[ev.severity] < SEVERITY_RANK[models.Severity.high]:
        return None
    key = f"external:{ev.source}:{ev.event_type}:{ev.technique or '-'}:{ev.src_ip or '-'}"
    return AlertSpec("external_sensor", ev.message[:300] or ev.event_type, ev.severity, ev.technique, key)


RULES: list[Callable[[Session, models.SecurityEvent], Optional[AlertSpec]]] = [
    rule_brute_force_ip,
    rule_brute_force_account,
    rule_login_after_failures,
    rule_rate_limited,
    rule_admin_granted,
    rule_external_high_severity,
]


# --------------------------------------------------------------------------- engine

def _raise_alert(db: Session, spec: AlertSpec, ev: models.SecurityEvent) -> models.Alert:
    at = as_utc(ev.created_at)
    existing = (
        db.query(models.Alert)
        .filter(
            models.Alert.dedup_key == spec.dedup_key,
            models.Alert.status == models.AlertStatus.open,
            models.Alert.last_seen_at >= at - DEDUP_WINDOW,
        )
        .order_by(models.Alert.last_seen_at.desc())
        .first()
    )
    if existing:
        existing.event_count += 1
        existing.last_seen_at = at
        existing.title = spec.title
        if SEVERITY_RANK[spec.severity] > SEVERITY_RANK[existing.severity]:
            existing.severity = spec.severity
        return existing

    alert = models.Alert(
        created_at=at, last_seen_at=at, rule=spec.rule, title=spec.title[:300], severity=spec.severity,
        technique=spec.technique, source=ev.source, src_ip=ev.src_ip, username=ev.username, dedup_key=spec.dedup_key,
    )
    db.add(alert)
    return alert


def evaluate(db: Session, ev: models.SecurityEvent) -> list[models.Alert]:
    alerts = []
    for rule in RULES:
        spec = rule(db, ev)
        if spec:
            alerts.append(_raise_alert(db, spec, ev))
            db.flush()
    return alerts


def record_event(
    db: Session,
    event_type: str,
    *,
    source: str = "aegis-api",
    severity: models.Severity = models.Severity.low,
    src_ip: Optional[str] = None,
    username: Optional[str] = None,
    message: str = "",
    technique: Optional[str] = None,
    detail: Optional[dict] = None,
    at: Optional[datetime] = None,
    commit: bool = True,
) -> tuple[models.SecurityEvent, list[models.Alert]]:
    ev = models.SecurityEvent(
        created_at=as_utc(at) if at else utcnow(), event_type=event_type, source=source,
        severity=models.Severity(severity),
        src_ip=src_ip, username=username, message=message[:500], technique=technique, detail=detail or {},
    )
    db.add(ev)
    db.flush()
    alerts = evaluate(db, ev)
    if commit:
        db.commit()
    return ev, alerts
