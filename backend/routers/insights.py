"""Analytics and reports, computed from real incidents plus simulated module telemetry."""
import random
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend import models, simulation
from backend.auth import get_current_user
from backend.database import get_db

router = APIRouter(prefix="/api", tags=["insights"])

ANALYTICS_DAYS = 14

REPORT_TYPES = {
    "executive": "Executive Summary",
    "security": "Security Operations Report",
    "compliance": "Compliance & Cloud Posture Report",
}


def as_utc(dt: datetime) -> datetime:
    """SQLite (and older Postgres columns) return naive datetimes; treat them as UTC."""
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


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


@router.get("/analytics/overview")
def analytics_overview(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    stats = _incident_stats(db)
    today = datetime.now(timezone.utc).date()
    days = [today - timedelta(days=i) for i in range(ANALYTICS_DAYS - 1, -1, -1)]
    per_day = {d: {s.value: 0 for s in models.Severity} for d in days}
    for inc in stats["incidents"]:
        if not inc.created_at:
            continue
        day = as_utc(inc.created_at).date()
        if day in per_day:
            per_day[day][inc.severity.value] += 1

    incident_trend = [{"date": d.isoformat(), **per_day[d]} for d in days]

    alert_trend = []
    for d in days:
        r = random.Random(f"alert-volume:{d.isoformat()}")
        alert_trend.append({"date": d.isoformat(), "alerts": r.randint(180, 480), "false_positives": r.randint(20, 90)})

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
        # Alert volume has no real source yet
        "alerts": {"simulated": True, "trend": alert_trend},
    }


@router.get("/reports")
def list_reports(current_user: models.User = Depends(get_current_user)):
    return [{"id": k, "title": v} for k, v in REPORT_TYPES.items()]


@router.get("/reports/{report_type}")
def generate_report(report_type: str, db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    if report_type not in REPORT_TYPES:
        raise HTTPException(status_code=404, detail="Unknown report type")

    stats = _incident_stats(db)
    incident_section = {
        "heading": "Incidents (live data)",
        "simulated": False,
        "items": [
            {"label": "Total incidents", "value": stats["total"]},
            {"label": "Open critical", "value": stats["open_critical"]},
            {"label": "Unassigned & open", "value": stats["unassigned_open"]},
            {"label": "Mean time to resolve", "value": f"{stats['mttr_hours']} h" if stats["mttr_hours"] is not None else "n/a"},
            *({"label": f"Severity: {k}", "value": v} for k, v in stats["by_severity"].items()),
            *({"label": f"Status: {k}", "value": v} for k, v in stats["by_status"].items()),
        ],
    }

    sections = [incident_section]
    if report_type == "executive":
        overview = simulation.dashboard_overview()
        sections.append({
            "heading": "Platform health",
            "simulated": True,
            "items": [{"label": k["label"], "value": f"{k['value']}{k['suffix']}"} for k in overview["kpis"]],
        })
        sections.append({
            "heading": "Top recommendations",
            "simulated": True,
            "items": [{"label": f"#{i + 1}", "value": rec} for i, rec in enumerate(overview["recommendations"])],
        })
    elif report_type == "security":
        soc = simulation.soc_overview()
        sections.append({
            "heading": "SOC activity",
            "simulated": True,
            "items": [
                {"label": "Alerts (24h)", "value": soc["stats"]["alerts_24h"]},
                {"label": "Mean time to detect", "value": f"{soc['stats']['mean_time_to_detect_min']} min"},
                *({"label": f"{t['id']} {t['name']}", "value": t["detections"]} for t in soc["techniques"][:5]),
            ],
        })
        dev = simulation.devsecops_overview()
        sections.append({
            "heading": "Application security",
            "simulated": True,
            "items": [
                {"label": "Open vulnerabilities", "value": dev["stats"]["open_vulnerabilities"]},
                {"label": "Secrets exposed", "value": dev["stats"]["secrets_exposed"]},
                {"label": "Pipeline pass rate", "value": f"{dev['stats']['pipeline_pass_rate']}%"},
            ],
        })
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
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": current_user.full_name,
        "sections": sections,
    }
