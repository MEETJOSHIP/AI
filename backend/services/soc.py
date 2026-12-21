"""SOC views over stored security events and the alerts raised by backend.services.detection."""
from datetime import timedelta

from sqlalchemy import func
from sqlalchemy.orm import Session

from backend import models
from backend.services import mitre
from backend.services.detection import LOGIN_FAILED
from backend.services.timeutil import iso, utcnow

TECHNIQUE_WINDOW_DAYS = 7


def alert_out(a: models.Alert) -> dict:
    return {
        "id": a.id,
        "timestamp": iso(a.last_seen_at),
        "first_seen": iso(a.created_at),
        "text": a.title,
        "severity": a.severity.value,
        "source": a.source,
        "technique": a.technique,
        "technique_name": mitre.technique_name(a.technique) or None,
        "rule": a.rule,
        "status": a.status.value,
        "event_count": a.event_count,
        "src_ip": a.src_ip,
        "username": a.username,
    }


def event_out(e: models.SecurityEvent) -> dict:
    return {
        "id": e.id, "timestamp": iso(e.created_at), "event_type": e.event_type, "source": e.source,
        "severity": e.severity.value, "src_ip": e.src_ip, "username": e.username, "message": e.message,
        "technique": e.technique,
    }


def recent_alerts(db: Session, limit: int = 6) -> list[dict]:
    rows = db.query(models.Alert).order_by(models.Alert.last_seen_at.desc()).limit(limit).all()
    return [alert_out(a) for a in rows]


def soc_overview(db: Session) -> dict:
    now = utcnow()
    since_24h = now - timedelta(hours=24)
    since_tech = now - timedelta(days=TECHNIQUE_WINDOW_DAYS)

    events_24h = db.query(models.SecurityEvent).filter(models.SecurityEvent.created_at >= since_24h).count()
    failed_logins_24h = (db.query(models.SecurityEvent)
                         .filter(models.SecurityEvent.created_at >= since_24h, models.SecurityEvent.event_type == LOGIN_FAILED)
                         .count())
    alerts_24h = db.query(models.Alert).filter(models.Alert.last_seen_at >= since_24h).count()
    open_alerts = db.query(models.Alert).filter(models.Alert.status == models.AlertStatus.open).count()

    technique_counts = dict(
        db.query(models.Alert.technique, func.count(models.Alert.id))
        .filter(models.Alert.technique.isnot(None), models.Alert.last_seen_at >= since_tech)
        .group_by(models.Alert.technique)
        .all()
    )
    techniques = [
        {"id": tid, "name": mitre.technique_name(tid) or tid, "tactic": mitre.tactic_of(tid) or "Other", "detections": count}
        for tid, count in technique_counts.items()
    ]
    techniques.sort(key=lambda t: (-t["detections"], t["id"]))
    tactics = [{"tactic": tactic, "detections": sum(t["detections"] for t in techniques if t["tactic"] == tactic)}
               for tactic in mitre.TACTIC_ORDER]

    source_rows = (
        db.query(models.SecurityEvent.src_ip, func.count(models.SecurityEvent.id))
        .filter(models.SecurityEvent.created_at >= since_24h, models.SecurityEvent.src_ip.isnot(None))
        .group_by(models.SecurityEvent.src_ip)
        .order_by(func.count(models.SecurityEvent.id).desc())
        .limit(8)
        .all()
    )
    failed_by_ip = dict(
        db.query(models.SecurityEvent.src_ip, func.count(models.SecurityEvent.id))
        .filter(models.SecurityEvent.created_at >= since_24h, models.SecurityEvent.event_type == LOGIN_FAILED,
                models.SecurityEvent.src_ip.in_([ip for ip, _ in source_rows] or [""]))
        .group_by(models.SecurityEvent.src_ip)
        .all()
    )
    top_sources = [{"ip": ip, "events": count, "failed_logins": failed_by_ip.get(ip, 0)} for ip, count in source_rows]

    alerts = db.query(models.Alert).order_by(models.Alert.last_seen_at.desc()).limit(15).all()
    events = db.query(models.SecurityEvent).order_by(models.SecurityEvent.created_at.desc()).limit(15).all()

    return {
        "stats": {
            "events_24h": events_24h,
            "alerts_24h": alerts_24h,
            "open_alerts": open_alerts,
            "failed_logins_24h": failed_logins_24h,
        },
        "technique_window_days": TECHNIQUE_WINDOW_DAYS,
        "alerts": [alert_out(a) for a in alerts],
        "events": [event_out(e) for e in events],
        "techniques": techniques,
        "tactics": tactics,
        "top_sources": top_sources,
    }
