"""Read-only data tools shared by both copilot engines (rule-based and Claude).

Each tool returns a JSON-serialisable dict. The Claude engine exposes them as tools; the
rule-based engine calls them directly.
"""
from typing import Any, Callable

from sqlalchemy.orm import Session

from backend import models, simulation
from backend.services import devsecops, noc, soc
from backend.services.timeutil import iso

LIST_LIMIT_MAX = 20


def _incident_out(i: models.Incident, users: dict) -> dict:
    assignee = users.get(i.assigned_to)
    return {
        "id": str(i.id), "title": i.title, "severity": i.severity.value, "status": i.status.value,
        "assignee": assignee.full_name if assignee else None, "created_at": iso(i.created_at),
    }


def incident_stats(db: Session, user: models.User, **_: Any) -> dict:
    open_q = db.query(models.Incident).filter(models.Incident.status != models.Status.resolved)
    by_sev = {s.value: open_q.filter(models.Incident.severity == s).count() for s in models.Severity}
    return {
        "open_total": open_q.count(),
        "open_by_severity": by_sev,
        "open_unassigned": open_q.filter(models.Incident.assigned_to.is_(None)).count(),
        "open_assigned_to_me": open_q.filter(models.Incident.assigned_to == user.id).count(),
        "resolved_total": db.query(models.Incident).filter(models.Incident.status == models.Status.resolved).count(),
    }


def list_incidents(db: Session, user: models.User, status: str = "open_or_investigating", severity: str = "any",
                   assignee: str = "anyone", limit: int = 10, **_: Any) -> dict:
    q = db.query(models.Incident)
    if status == "open_or_investigating":
        q = q.filter(models.Incident.status != models.Status.resolved)
    elif status in models.Status.__members__:
        q = q.filter(models.Incident.status == models.Status(status))
    if severity in models.Severity.__members__:
        q = q.filter(models.Incident.severity == models.Severity(severity))
    if assignee == "me":
        q = q.filter(models.Incident.assigned_to == user.id)
    elif assignee == "unassigned":
        q = q.filter(models.Incident.assigned_to.is_(None))
    total = q.count()
    limit = max(1, min(int(limit or 10), LIST_LIMIT_MAX))
    rows = q.order_by(models.Incident.created_at.desc()).limit(limit).all()
    users = {u.id: u for u in db.query(models.User).all()}
    return {"total_matching": total, "incidents": [_incident_out(i, users) for i in rows]}


def soc_status(db: Session, user: models.User, **_: Any) -> dict:
    o = soc.soc_overview(db)
    return {"stats": o["stats"], "open_alerts": [a for a in o["alerts"] if a["status"] == "open"][:10],
            "top_techniques_7d": o["techniques"][:6], "top_sources_24h": o["top_sources"][:5]}


def noc_status(db: Session, user: models.User, **_: Any) -> dict:
    o = noc.noc_overview(db)
    return {"stats": o["stats"], "host": o["host"],
            "targets": [{k: t[k] for k in ("name", "host", "port", "zone", "status", "latency_ms", "error")} for t in o["targets"]]}


def devsecops_status(db: Session, user: models.User, **_: Any) -> dict:
    o = devsecops.devsecops_overview(db)
    scan = o["scan"]
    if scan is None:
        return {"scan": None, "note": "No DevSecOps scan has been run yet.", "git": o["git"]}
    return {
        "last_scan": scan["finished_at"], "scan_status": scan["status"], "scan_error": scan["error"],
        "dependencies": scan["dependencies"], "vulnerability_totals": scan["vulnerability_totals"],
        "top_vulnerabilities": scan["vulnerabilities"][:8],
        "secrets_found": len(scan["secrets"]), "secrets": scan["secrets"][:5],
        "git": {"branch": o["git"]["branch"], "uncommitted_changes": o["git"]["uncommitted_changes"],
                "recent_commits": o["git"]["commits"][:5]},
    }


def cloud_status(db: Session, user: models.User, **_: Any) -> dict:
    c = simulation.cloud_overview()
    return {"simulated": True, "note": "CloudOps has no cloud account connected; these figures are simulated demo data.",
            "stats": c["stats"], "findings": c["findings"][:6], "compliance": c["compliance"]}


TOOLS: dict[str, Callable[..., dict]] = {
    "get_incident_stats": incident_stats,
    "list_incidents": list_incidents,
    "get_soc_status": soc_status,
    "get_noc_status": noc_status,
    "get_devsecops_status": devsecops_status,
    "get_cloud_status": cloud_status,
}
