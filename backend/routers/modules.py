"""Module endpoints: SOC, NOC, Digital Twin, DevSecOps, CloudOps and the command-center overview.

Everything except CloudOps reads real data. Each response carries `simulated` so the UI can
label it; CloudOps is `simulated: true` because no cloud account is connected.
"""
import hmac
import os
from typing import Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Request, Response
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend import models, schemas, simulation
from backend.auth import get_current_user, require_role
from backend.database import get_db
from backend.limiter import limiter
from backend.services import audit, detection, devsecops, noc, overview, soc

router = APIRouter(prefix="/api", tags=["modules"])

SOC_TRIAGE_ROLES = (models.Role.admin, models.Role.manager, models.Role.soc_analyst)
NOC_ADMIN_ROLES = (models.Role.admin, models.Role.noc_engineer)
MAX_INGEST_BATCH = 100


def _live(data: dict) -> dict:
    return {"simulated": False, **data}


# --------------------------------------------------------------------------- command center

@router.get("/dashboard/overview")
def dashboard_overview(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    return _live(overview.dashboard_overview(db))


# --------------------------------------------------------------------------- SOC

@router.get("/soc/overview")
def soc_overview(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    return _live(soc.soc_overview(db))


@router.patch("/soc/alerts/{alert_id}")
def update_alert(
    alert_id: int,
    payload: schemas.AlertUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_role(*SOC_TRIAGE_ROLES)),
):
    alert = db.get(models.Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    if alert.status != payload.status:
        audit.record(db, "alert.status_changed", actor=current_user, target_type="alert", target_id=alert.id,
                     detail={"title": alert.title, "from": alert.status.value, "to": payload.status.value}, request=request)
        alert.status = payload.status
        alert.acknowledged_by = current_user.id if payload.status == models.AlertStatus.acknowledged else None
    db.commit()
    db.refresh(alert)
    return soc.alert_out(alert)


def require_ingest_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    """Runs before body validation, so unauthenticated callers learn nothing about the payload format."""
    expected = os.getenv("INGEST_API_KEY", "")
    if not expected:
        raise HTTPException(status_code=503, detail="Event ingest is disabled: set INGEST_API_KEY on the server")
    if not x_api_key or not hmac.compare_digest(x_api_key.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


@router.post("/soc/events", status_code=202)
@limiter.limit("120/minute")
def ingest_events(
    request: Request,
    events: list[schemas.IngestEvent] = Body(..., min_length=1, max_length=MAX_INGEST_BATCH),
    _key: None = Depends(require_ingest_key),
    db: Session = Depends(get_db),
):
    """Push events from external sensors. Authenticate with the X-API-Key header (INGEST_API_KEY)."""
    alert_ids = set()
    for ev in events:
        _, alerts = detection.record_event(
            db, detection.INGEST_PREFIX + ev.event_type, source=ev.source, severity=ev.severity, src_ip=ev.src_ip,
            username=ev.username, message=ev.message, technique=ev.technique, commit=False,
        )
        alert_ids.update(a.id for a in alerts)
    db.commit()
    return {"accepted": len(events), "alerts": sorted(alert_ids)}


# --------------------------------------------------------------------------- NOC / Digital Twin

@router.get("/noc/overview")
def noc_overview(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    return _live(noc.noc_overview(db))


@router.post("/noc/targets", status_code=201)
def add_target(
    payload: schemas.TargetCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_role(*NOC_ADMIN_ROLES)),
):
    target = models.MonitoredTarget(**payload.model_dump())
    db.add(target)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=400, detail="A target with this name already exists")
    status, latency, error = noc.tcp_check(target.host, target.port)
    target.last_status, target.last_latency_ms, target.last_error = status, latency, error
    target.last_checked_at = noc.utcnow()
    audit.record(db, "noc.target_added", actor=current_user, target_type="target", target_id=target.id,
                 detail={"name": target.name, "host": target.host, "port": target.port}, request=request)
    db.commit()
    db.refresh(target)
    return noc.target_out(target)


@router.delete("/noc/targets/{target_id}", status_code=204)
def delete_target(
    target_id: int,
    request: Request,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_role(*NOC_ADMIN_ROLES)),
):
    target = db.get(models.MonitoredTarget, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    audit.record(db, "noc.target_removed", actor=current_user, target_type="target", target_id=target.id,
                 detail={"name": target.name, "host": target.host, "port": target.port}, request=request)
    db.delete(target)
    db.commit()
    return Response(status_code=204)


@router.get("/twin/topology")
def twin_topology(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    return _live(noc.twin_topology(db))


# --------------------------------------------------------------------------- DevSecOps

@router.get("/devsecops/overview")
def devsecops_overview(db: Session = Depends(get_db), current_user: models.User = Depends(get_current_user)):
    return _live(devsecops.devsecops_overview(db))


@router.post("/devsecops/scan")
@limiter.limit("5/minute")
def run_devsecops_scan(
    request: Request,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    run = devsecops.run_scan(db, current_user)
    audit.record(db, "devsecops.scan", actor=current_user, target_type="scan", target_id=run.id,
                 detail={"status": run.status, "vulnerabilities": len((run.result or {}).get("vulnerabilities", [])),
                         "secrets": len((run.result or {}).get("secrets", []))}, request=request)
    db.commit()
    return devsecops.scan_out(run)


# --------------------------------------------------------------------------- CloudOps (simulated)

@router.get("/cloud/overview")
def cloud_overview(current_user: models.User = Depends(get_current_user)):
    return {"simulated": True, **simulation.cloud_overview()}
