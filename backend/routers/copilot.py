"""AI Copilot.

Uses Claude (backend.services.copilot_ai) when credentials are configured, and the
rule-based engine below otherwise or when the Claude API is unavailable. Both engines read
the same tools (backend.services.copilot_tools); the response's `engine` says which answered.
"""
import logging
import re

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from backend import models, schemas
from backend.auth import get_current_user
from backend.database import get_db
from backend.limiter import limiter
from backend.services import copilot_ai, overview
from backend.services import copilot_tools as tools

log = logging.getLogger("aegis.copilot")
router = APIRouter(prefix="/api/copilot", tags=["copilot"])

SUGGESTIONS = [
    "How many open critical incidents are there?",
    "Show my assigned incidents",
    "Which incidents are unassigned?",
    "What are the latest incidents?",
    "Are any monitored services down?",
    "What are the open SOC alerts?",
    "Which MITRE techniques are most active?",
    "Do we have vulnerable dependencies or leaked secrets?",
    "What are the top cloud findings?",
    "Give me a security posture summary",
]


def _has(text: str, *words: str) -> bool:
    return any(re.search(rf"\b{re.escape(w)}", text) for w in words)


def _fmt(i: dict) -> str:
    return f"• [{i['severity'].upper()}] {i['title']} ({i['status']})"


def answer_question(question: str, db: Session, user: models.User) -> str:
    q = question.lower().strip()

    if _has(q, "help", "what can you") or not q:
        return "I can answer questions like:\n" + "\n".join(f"• {s}" for s in SUGGESTIONS)

    if _has(q, "my ", "assigned to me", "mine"):
        res = tools.list_incidents(db, user, assignee="me")
        if not res["total_matching"]:
            return "You have no open incidents assigned to you."
        return f"You have {res['total_matching']} open incident(s):\n" + "\n".join(_fmt(i) for i in res["incidents"])

    if _has(q, "unassigned", "not assigned", "nobody"):
        res = tools.list_incidents(db, user, assignee="unassigned")
        if not res["total_matching"]:
            return "Every open incident has an owner."
        return f"{res['total_matching']} open incident(s) have no assignee:\n" + "\n".join(_fmt(i) for i in res["incidents"])

    if _has(q, "latest", "recent", "newest", "last"):
        res = tools.list_incidents(db, user, status="any", limit=5)
        if not res["incidents"]:
            return "There are no incidents recorded yet."
        return "Most recent incidents:\n" + "\n".join(_fmt(i) for i in res["incidents"])

    if _has(q, "device", "network", "noc", "down", "service", "reachab", "latency", "outage", "monitor"):
        noc = tools.noc_status(db, user)
        s = noc["stats"]
        head = (f"{s['targets_up']} of {s['targets_total']} monitored targets are up"
                f" ({s['targets_degraded']} slow, {s['targets_down']} down). "
                f"Host CPU {noc['host']['cpu']}%, memory {noc['host']['memory']}%.")
        bad = [t for t in noc["targets"] if t["status"] != "up"]
        if not bad:
            return head + "\nEverything is reachable."
        return head + "\n" + "\n".join(
            f"• {t['name']} ({t['host']}:{t['port']}): {t['status']}" + (f", {t['error']}" if t["error"] else "")
            + (f", {t['latency_ms']} ms" if t["latency_ms"] is not None else "") for t in bad)

    if _has(q, "cloud", "aws", "azure", "gcp", "cost", "bucket"):
        cloud = tools.cloud_status(db, user)
        lines = [f"Monthly cloud spend ≈ ${cloud['stats']['monthly_cost']:,} across "
                 f"{cloud['stats']['total_resources']} resources. [simulated: no cloud account is connected]",
                 "Top findings:"]
        lines += [f"• [{f['severity'].upper()}] {f['provider']} {f['resource']}: {f['issue']}" for f in cloud["findings"][:5]]
        return "\n".join(lines)

    if _has(q, "mitre", "technique", "tactic", "att&ck"):
        soc = tools.soc_status(db, user)
        if not soc["top_techniques_7d"]:
            return "No detections mapped to MITRE ATT&CK techniques in the last 7 days."
        lines = ["Most active MITRE ATT&CK techniques (7 days, by alert count):"]
        lines += [f"• {t['id']} {t['name']} ({t['tactic']}): {t['detections']}" for t in soc["top_techniques_7d"]]
        return "\n".join(lines)

    if _has(q, "alert", "soc", "attack", "brute", "threat", "suspicious"):
        soc = tools.soc_status(db, user)
        s = soc["stats"]
        head = (f"{s['open_alerts']} open alert(s); {s['alerts_24h']} active in the last 24h, "
                f"{s['events_24h']} security events and {s['failed_logins_24h']} failed logins.")
        if not soc["open_alerts"]:
            return head
        return head + "\n" + "\n".join(f"• [{a['severity'].upper()}] {a['text']}" for a in soc["open_alerts"][:8])

    if _has(q, "vuln", "cve", "devsecops", "dependenc", "secret", "leak", "commit", "scan"):
        dev = tools.devsecops_status(db, user)
        if dev.get("scan", "x") is None:
            return "No DevSecOps scan has been run yet. Open DevSecOps and click Run scan."
        t = dev["vulnerability_totals"]
        msg = (f"Last scan ({dev['dependencies']['total']} dependencies): {t['critical']} critical, {t['high']} high, "
               f"{t['medium']} medium, {t['low']} low, {t['unknown']} unrated vulnerabilities; "
               f"{dev['secrets_found']} possible secret(s) in tracked files.")
        if dev["scan_error"]:
            msg += f"\nNote: {dev['scan_error']}"
        msg += "".join(f"\n• {v['id']} in {v['package']} {v['version']} ({v['severity']})" for v in dev["top_vulnerabilities"][:5])
        return msg

    if _has(q, "critical", "how many", "count", "incident", "open"):
        stats = tools.incident_stats(db, user)
        crit = tools.list_incidents(db, user, severity="critical")
        msg = f"There are {stats['open_total']} open incident(s), {stats['open_by_severity']['critical']} of them critical."
        if crit["incidents"]:
            msg += "\n" + "\n".join(_fmt(i) for i in crit["incidents"])
        return msg

    if _has(q, "summary", "posture", "status", "overview", "health"):
        data = overview.dashboard_overview(db)
        kpis = ", ".join(f"{k['label']} {k['value'] if k['value'] is not None else 'n/a'}{k['suffix'] if k['value'] is not None else ''}"
                         for k in data["kpis"])
        return (f"Open incidents: {tools.incident_stats(db, user)['open_total']}.\n{kpis}.\n"
                f"Top recommendation: {data['recommendations'][0]}")

    return ("I don't have an answer for that. I'm the rule-based assistant over your incidents, SOC alerts, "
            "NOC checks and DevSecOps scans. Try one of these:\n" + "\n".join(f"• {s}" for s in SUGGESTIONS[:4]))


@router.get("/suggestions")
def suggestions(current_user: models.User = Depends(get_current_user)):
    return SUGGESTIONS


@router.get("/info")
def info(current_user: models.User = Depends(get_current_user)):
    if copilot_ai.enabled():
        return {"engine": "claude", "model": copilot_ai.MODEL}
    return {"engine": "rule-based", "model": None}


@router.post("/ask", response_model=schemas.CopilotAnswer)
@limiter.limit("20/minute")
def ask(
    request: Request,
    payload: schemas.CopilotQuestion,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    notice = None
    if copilot_ai.enabled():
        try:
            answer = copilot_ai.ask(payload.question, db, current_user)
            return {"answer": answer, "engine": "claude", "model": copilot_ai.MODEL}
        except copilot_ai.CopilotUnavailable as exc:
            log.warning("Claude copilot unavailable, using rule-based answers: %s", exc)
            notice = f"Claude is unavailable ({exc}); this answer is rule-based."
    return {"answer": answer_question(payload.question, db, current_user), "engine": "rule-based", "notice": notice}
