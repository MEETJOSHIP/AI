"""Command-center numbers computed from the real data sources (incidents, SOC, NOC, DevSecOps).

Every KPI carries a `hint` that states exactly how it is calculated.
"""
from datetime import timedelta

from sqlalchemy.orm import Session

from backend import models
from backend.services import devsecops, noc, soc
from backend.services.timeutil import utcnow


def _clamp(v: float) -> int:
    return int(round(max(0.0, min(100.0, v))))


def _open_incident_counts(db: Session) -> dict:
    rows = db.query(models.Incident.severity).filter(models.Incident.status != models.Status.resolved).all()
    counts = {s.value: 0 for s in models.Severity}
    for (sev,) in rows:
        counts[sev.value] += 1
    return counts


def _open_alert_counts(db: Session) -> dict:
    rows = db.query(models.Alert.severity).filter(models.Alert.status == models.AlertStatus.open).all()
    counts = {s.value: 0 for s in models.Severity}
    for (sev,) in rows:
        counts[sev.value] += 1
    return counts


def compute_state(db: Session) -> dict:
    """Gather everything the dashboard, reports and copilot summarise."""
    return {
        "incidents": _open_incident_counts(db),
        "alerts": _open_alert_counts(db),
        "noc": noc.noc_overview(db),
        "devsecops": devsecops.devsecops_overview(db),
        "unassigned_open": db.query(models.Incident).filter(models.Incident.status != models.Status.resolved,
                                                            models.Incident.assigned_to.is_(None)).count(),
    }


def security_score(state: dict) -> int:
    inc, al, dev = state["incidents"], state["alerts"], state["devsecops"]
    vt = dev["vulnerability_totals"]
    secrets = dev["stats"]["secrets_found"] or 0
    penalty = (15 * inc["critical"] + 6 * inc["high"] + 2 * inc["medium"]
               + 8 * al["critical"] + 3 * al["high"] + 1 * al["medium"]
               + 6 * vt["critical"] + 2 * vt["high"] + 10 * secrets)
    return _clamp(100 - penalty)


def kpis(state: dict) -> list[dict]:
    noc_stats, host, dev = state["noc"]["stats"], state["noc"]["host"], state["devsecops"]
    vt = dev["vulnerability_totals"]
    patch = None if dev["scan"] is None else _clamp(100 - (10 * vt["critical"] + 4 * vt["high"] + 1 * vt["medium"]))
    return [
        {"key": "security_score", "label": "Security Score", "value": security_score(state), "suffix": "/100",
         "hint": "100 minus weighted open incidents, open alerts, known vulnerabilities and exposed secrets"},
        {"key": "service_availability", "label": "Service Reachability", "value": noc_stats["reachable_pct"], "suffix": "%",
         "hint": "Share of NOC targets answering a TCP connection right now"},
        {"key": "host_headroom", "label": "Host Headroom", "value": _clamp(100 - max(host["cpu"], host["memory"])), "suffix": "%",
         "hint": "100 minus the higher of CPU and memory use on the API host"},
        {"key": "patch_health", "label": "Patch Health", "value": patch, "suffix": "%",
         "hint": "100 minus weighted known dependency vulnerabilities from the last DevSecOps scan"},
    ]


def recommendations(state: dict, db: Session) -> list[str]:
    recs = []
    inc, al = state["incidents"], state["alerts"]
    if inc["critical"]:
        recs.append(f"Triage {inc['critical']} open critical incident(s) first")
    brute = (db.query(models.Alert).filter(models.Alert.status == models.AlertStatus.open,
                                           models.Alert.rule.in_(["brute_force_ip", "rate_limited"]),
                                           models.Alert.src_ip.isnot(None))
             .order_by(models.Alert.last_seen_at.desc()).first())
    if brute:
        recs.append(f"Block or rate-limit {brute.src_ip}: {brute.title}")
    takeover = (db.query(models.Alert).filter(models.Alert.status == models.AlertStatus.open,
                                              models.Alert.rule == "login_after_failures").first())
    if takeover:
        recs.append(f"Reset credentials and review sessions for {takeover.username}")
    if al["critical"] + al["high"] and not (brute or takeover):
        recs.append(f"Review {al['critical'] + al['high']} open high/critical SOC alert(s)")
    down = [t for t in state["noc"]["targets"] if t["status"] == "down"]
    if down:
        recs.append("Restore reachability: " + ", ".join(t["name"] for t in down[:3]) + (" …" if len(down) > 3 else ""))
    dev = state["devsecops"]
    if dev["scan"] is None:
        recs.append("Run the first DevSecOps scan to check dependencies and secrets")
    else:
        worst = next((v for v in dev["scan"]["vulnerabilities"] if v["severity"] in ("critical", "high")), None)
        if worst:
            fix = f" (fixed in {worst['fixed_in'][0]})" if worst["fixed_in"] else ""
            recs.append(f"Upgrade {worst['package']} {worst['version']}{fix}: {worst['id']}")
        if dev["scan"]["secrets"]:
            s = dev["scan"]["secrets"][0]
            recs.append(f"Remove and rotate the credential in {s['file']}:{s['line']}")
    if state["unassigned_open"]:
        recs.append(f"Assign owners to {state['unassigned_open']} unassigned open incident(s)")
    return recs[:6] or ["No urgent actions. Keep monitoring."]


def dashboard_overview(db: Session) -> dict:
    state = compute_state(db)
    since = utcnow() - timedelta(hours=24)
    recent = db.query(models.Alert).filter(models.Alert.last_seen_at >= since)
    traffic = [{"time": p["time"], "mbps": round((p["inbound_kbps"] + p["outbound_kbps"]) / 1000, 3)}
               for p in state["noc"]["bandwidth"]]
    return {
        "kpis": kpis(state),
        "alerts": soc.recent_alerts(db, 6),
        "traffic": traffic,
        "recommendations": recommendations(state, db),
        "threat_map": {
            "attack_sources": len({a.src_ip for a in recent if a.src_ip}),
            "targeted_accounts": len({a.username for a in recent if a.username}),
        },
    }
