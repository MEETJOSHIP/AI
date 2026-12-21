"""Analytics and reports, computed from the database and the live module sources.

Only the compliance report's cloud sections are simulated (no cloud account is connected);
they are flagged `simulated: true`.
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend import models, simulation
from backend.auth import get_current_user
from backend.database import get_db
from backend.services import overview, soc
from backend.services.timeutil import as_utc, utcnow

router = APIRouter(prefix="/api", tags=["insights"])

ANALYTICS_DAYS = 14

REPORT_TYPES = {
    "executive": "Executive Summary",
    "security": "Security Operations Report",
    "compliance": "Compliance & Cloud Posture Report",
}


def _incident_stats(db: Session) -> dict:
    incidents = db.query(models.Incident).all()
    by_severity = {s.value: 0 for s in models.Severity}
    by_status = {s.value: 0 for s in models.Status}
    resolution_hours = []
    for inc in incidents:
        by_severity[inc.severity.value] += 1
        by_status[inc.status.value] += 1
        if inc.status == models.Status.resolved and inc.created_at and inc.updated_at:
            delta = as_utc(inc.updated_at) - as_utc(inc.created_at)
            resolution_hours.append(max(delta.total_seconds(), 0) / 3600)
    mttr = round(sum(resolution_hours) / len(resolution_hours), 2) if resolution_hours else None
    open_critical = sum(1 for i in incidents if i.severity == models.Severity.critical and i.status != models.Status.resolved)
    unassigned = sum(1 for i in incidents if i.assigned_to is None and i.status != models.Status.resolved)
    return {
        "incidents": incidents,
        "total": len(incidents),
        "by_severity": by_severity,
        "by_status": by_status,
        "mttr_hours": mttr,
        "open_critical": open_critical,
        "unassigned_open": unassigned,
    }


def _per_day(timestamps, days) -> dict:
    counts = {d: 0 for d in days}
    for ts in timestamps:
        day = as_utc(ts).date()
        if day in counts:
            counts[day] += 1
    return counts


@router.get("/analytics/overview")
def analytics_overview(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    stats = _incident_stats(db)
    today = utcnow().date()
    days = [today - timedelta(days=i) for i in range(ANALYTICS_DAYS - 1, -1, -1)]
    start = utcnow() - timedelta(days=ANALYTICS_DAYS + 1)

    per_day = {d: {s.value: 0 for s in models.Severity} for d in days}
    for inc in stats["incidents"]:
        if not inc.created_at:
            continue
        day = as_utc(inc.created_at).date()
        if day in per_day:
            per_day[day][inc.severity.value] += 1
    incident_trend = [{"date": d.isoformat(), **per_day[d]} for d in days]

    alert_times = [a for (a,) in db.query(models.Alert.created_at).filter(models.Alert.created_at >= start)]
    event_times = [e for (e,) in db.query(models.SecurityEvent.created_at).filter(models.SecurityEvent.created_at >= start)]
    alerts_per_day, events_per_day = _per_day(alert_times, days), _per_day(event_times, days)
    alert_trend = [{"date": d.isoformat(), "alerts": alerts_per_day[d], "events": events_per_day[d]} for d in days]

    return {
        "incidents": {
            "total": stats["total"],
            "by_severity": stats["by_severity"],
            "by_status": stats["by_status"],
            "mttr_hours": stats["mttr_hours"],
            "open_critical": stats["open_critical"],
            "unassigned_open": stats["unassigned_open"],
            "trend": incident_trend,
        },
        "alerts": {"simulated": False, "trend": alert_trend},
    }


@router.get("/reports")
def list_reports(current_user: models.User = Depends(get_current_user)):
    return [{"id": k, "title": v} for k, v in REPORT_TYPES.items()]


def _kpi_value(k: dict) -> str:
    return "n/a" if k["value"] is None else f"{k['value']}{k['suffix']}"


@router.get("/reports/{report_type}")
def generate_report(report_type: str, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    if report_type not in REPORT_TYPES:
        raise HTTPException(status_code=404, detail="Unknown report type")

    stats = _incident_stats(db)
    sections = [{
        "heading": "Incidents",
        "simulated": False,
        "items": [
            {"label": "Total incidents", "value": stats["total"]},
            {"label": "Open critical", "value": stats["open_critical"]},
            {"label": "Unassigned & open", "value": stats["unassigned_open"]},
            {"label": "Mean time to resolve", "value": f"{stats['mttr_hours']} h" if stats["mttr_hours"] is not None else "n/a"},
            *({"label": f"Severity: {k}", "value": v} for k, v in stats["by_severity"].items()),
            *({"label": f"Status: {k}", "value": v} for k, v in stats["by_status"].items()),
        ],
    }]

    if report_type == "executive":
        state = overview.compute_state(db)
        sections.append({"heading": "Platform health", "simulated": False,
                         "items": [{"label": k["label"], "value": _kpi_value(k)} for k in overview.kpis(state)]})
        sections.append({"heading": "Recommended actions", "simulated": False,
                         "items": [{"label": f"#{i + 1}", "value": rec}
                                   for i, rec in enumerate(overview.recommendations(state, db))]})
    elif report_type == "security":
        s = soc.soc_overview(db)
        sections.append({
            "heading": "SOC activity (24h)",
            "simulated": False,
            "items": [
                {"label": "Security events", "value": s["stats"]["events_24h"]},
                {"label": "Alerts active", "value": s["stats"]["alerts_24h"]},
                {"label": "Open alerts", "value": s["stats"]["open_alerts"]},
                {"label": "Failed logins", "value": s["stats"]["failed_logins_24h"]},
                *({"label": f"{t['id']} {t['name']} (7d)", "value": t["detections"]} for t in s["techniques"][:5]),
            ],
        })
        dev = overview.devsecops.devsecops_overview(db)
        if dev["scan"] is None:
            items = [{"label": "Last scan", "value": "never: run a DevSecOps scan"}]
        else:
            vt = dev["vulnerability_totals"]
            items = [
                {"label": "Last scan", "value": dev["scan"]["finished_at"]},
                {"label": "Dependencies checked", "value": dev["scan"]["dependencies"]["total"]},
                {"label": "Known vulnerabilities", "value": f"{vt['critical']} critical, {vt['high']} high, "
                                                           f"{vt['medium']} medium, {vt['low']} low, {vt['unknown']} unrated"},
                {"label": "Possible secrets in repository", "value": len(dev["scan"]["secrets"])},
            ]
        sections.append({"heading": "Application security", "simulated": False, "items": items})
    else:  # compliance
        cloud = simulation.cloud_overview()
        sections.append({
            "heading": "Compliance scores",
            "simulated": True,
            "items": [{"label": c["framework"], "value": f"{c['score']}%"} for c in cloud["compliance"]],
        })
        sections.append({
            "heading": "Open cloud findings",
            "simulated": True,
            "items": [{"label": f"[{f['severity']}] {f['provider']} {f['resource']}", "value": f["issue"]}
                      for f in cloud["findings"]],
        })

    return {
        "id": report_type,
        "title": REPORT_TYPES[report_type],
        "generated_at": utcnow().isoformat(),
        "generated_by": current_user.full_name,
        "sections": sections,
    }
