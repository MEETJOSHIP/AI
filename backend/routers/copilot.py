"""AI Copilot (rule-based).

Answers common ops/security questions from the live incident database and the
simulated module telemetry. No external LLM is called, so it works offline and
needs no API key; the response says so via `engine: "rule-based"`.
"""
import re

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend import models, schemas, simulation
from backend.auth import get_current_user
from backend.database import get_db

router = APIRouter(prefix="/api/copilot", tags=["copilot"])

SUGGESTIONS = [
    "How many open critical incidents are there?",
    "Show my assigned incidents",
    "Which incidents are unassigned?",
    "What are the latest incidents?",
    "Which network devices are down?",
    "What are the top cloud findings?",
    "Which MITRE techniques are most active?",
    "Give me a security posture summary",
]


def _has(text: str, *words: str) -> bool:
    return any(re.search(rf"\b{re.escape(w)}", text) for w in words)


def _fmt_incident(i: models.Incident) -> str:
    return f"• [{i.severity.value.upper()}] {i.title} ({i.status.value})"


def _open_incidents(db: Session):
    return db.query(models.Incident).filter(models.Incident.status != models.Status.resolved)


def answer_question(question: str, db: Session, user: models.User) -> str:
    q = question.lower().strip()

    if _has(q, "help", "what can you") or not q:
        return "I can answer questions like:\n" + "\n".join(f"• {s}" for s in SUGGESTIONS)

    if _has(q, "my ", "assigned to me", "mine"):
        mine = _open_incidents(db).filter(models.Incident.assigned_to == user.id).order_by(models.Incident.created_at.desc()).all()
        if not mine:
            return "You have no open incidents assigned to you."
        return f"You have {len(mine)} open incident(s):\n" + "\n".join(_fmt_incident(i) for i in mine[:10])

    if _has(q, "unassigned", "not assigned", "nobody"):
        rows = _open_incidents(db).filter(models.Incident.assigned_to.is_(None)).order_by(models.Incident.created_at.desc()).all()
        if not rows:
            return "Every open incident has an owner."
        return f"{len(rows)} open incident(s) have no assignee:\n" + "\n".join(_fmt_incident(i) for i in rows[:10])

    if _has(q, "latest", "recent", "newest", "last"):
        rows = db.query(models.Incident).order_by(models.Incident.created_at.desc()).limit(5).all()
        if not rows:
            return "There are no incidents recorded yet."
        return "Most recent incidents:\n" + "\n".join(_fmt_incident(i) for i in rows)

    if _has(q, "device", "network", "noc", "down", "router", "switch", "outage"):
        noc = simulation.noc_overview()
        bad = [d for d in noc["devices"] if d["status"] != "up"]
        head = (f"{noc['stats']['devices_up']}/{noc['stats']['devices_total']} devices are up "
                f"(availability {noc['stats']['availability']}%). [simulated telemetry]")
        if not bad:
            return head + "\nNo devices are down or degraded."
        return head + "\n" + "\n".join(f"• {d['name']} ({d['site']}): {d['status']}" for d in bad)

    if _has(q, "cloud", "aws", "azure", "gcp", "cost", "bucket", "posture finding"):
        cloud = simulation.cloud_overview()
        lines = [f"Monthly cloud spend ≈ ${cloud['stats']['monthly_cost']:,} across "
                 f"{cloud['stats']['total_resources']} resources. [simulated telemetry]",
                 "Top findings:"]
        lines += [f"• [{f['severity'].upper()}] {f['provider']} {f['resource']}: {f['issue']}" for f in cloud["findings"][:5]]
        return "\n".join(lines)

    if _has(q, "mitre", "technique", "tactic", "att&ck", "attack"):
        soc = simulation.soc_overview()
        lines = ["Most active MITRE ATT&CK techniques (24h): [simulated telemetry]"]
        lines += [f"• {t['id']} {t['name']} ({t['tactic']}): {t['detections']} detections" for t in soc["techniques"][:5]]
        return "\n".join(lines)

    if _has(q, "vuln", "cve", "devsecops", "pipeline", "secret"):
        dev = simulation.devsecops_overview()
        t = dev["vulnerability_totals"]
        return (f"Open vulnerabilities: {t['critical']} critical, {t['high']} high, {t['medium']} medium, {t['low']} low. "
                f"Secrets exposed: {dev['stats']['secrets_exposed']}. Pipeline pass rate: "
                f"{dev['stats']['pipeline_pass_rate']}%. [simulated telemetry]")

    if _has(q, "critical", "how many", "count", "incident", "open"):
        open_q = _open_incidents(db)
        total_open = open_q.count()
        crit = open_q.filter(models.Incident.severity == models.Severity.critical).all()
        msg = f"There are {total_open} open incident(s), {len(crit)} of them critical."
        if crit:
            msg += "\n" + "\n".join(_fmt_incident(i) for i in crit[:10])
        return msg

    if _has(q, "summary", "posture", "status", "overview", "health"):
        overview = simulation.dashboard_overview()
        open_count = _open_incidents(db).count()
        kpis = ", ".join(f"{k['label']} {k['value']}{k['suffix']}" for k in overview["kpis"])
        return (f"Open incidents: {open_count} (live).\nPlatform health: {kpis} [simulated telemetry].\n"
                f"Top recommendation: {overview['recommendations'][0]}.")

    return ("I don't have an answer for that yet. I'm a rule-based assistant over your incident data "
            "and module telemetry. Try one of these:\n" + "\n".join(f"• {s}" for s in SUGGESTIONS[:4]))


@router.get("/suggestions")
def suggestions(current_user: models.User = Depends(get_current_user)):
    return SUGGESTIONS


@router.post("/ask", response_model=schemas.CopilotAnswer)
def ask(
    payload: schemas.CopilotQuestion,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    return {"answer": answer_question(payload.question, db, current_user), "engine": "rule-based"}
