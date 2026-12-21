import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend import models, schemas
from backend.database import get_db
from backend.auth import get_current_user, require_role

router = APIRouter(prefix="/api/incidents", tags=["incidents"])

NON_NULLABLE_FIELDS = {"title", "description", "severity", "status"}


def _get_incident_or_404(db: Session, incident_id: uuid.UUID) -> models.Incident:
    incident = db.get(models.Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


def _ensure_user_exists(db: Session, user_id: Optional[uuid.UUID]) -> None:
    if user_id is not None and db.get(models.User, user_id) is None:
        raise HTTPException(status_code=422, detail="assigned_to does not match any user")


@router.get("/", response_model=List[schemas.IncidentOut])
def list_incidents(
    status: Optional[models.Status] = None,
    severity: Optional[models.Severity] = None,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    query = db.query(models.Incident)
    if status:
        query = query.filter(models.Incident.status == status)
    if severity:
        query = query.filter(models.Incident.severity == severity)
    return query.order_by(models.Incident.created_at.desc()).all()


@router.get("/summary", response_model=schemas.IncidentSummary)
def incidents_summary(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    # Count in the database instead of loading every row into memory
    rows = (
        db.query(models.Incident.severity, func.count(models.Incident.id))
        .group_by(models.Incident.severity)
        .all()
    )
    summary = {sev.value: 0 for sev in models.Severity}
    for severity, count in rows:
        summary[severity.value] = count
    summary["total"] = sum(summary.values())
    return summary


@router.post("/", response_model=schemas.IncidentOut, status_code=201)
def create_incident(
    payload: schemas.IncidentCreate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    _ensure_user_exists(db, payload.assigned_to)
    incident = models.Incident(**payload.model_dump())
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


@router.patch("/{incident_id}", response_model=schemas.IncidentOut)
def update_incident(
    incident_id: uuid.UUID,
    payload: schemas.IncidentUpdate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    incident = _get_incident_or_404(db, incident_id)
    changes = payload.model_dump(exclude_unset=True)

    null_fields = sorted(f for f, v in changes.items() if v is None and f in NON_NULLABLE_FIELDS)
    if null_fields:
        raise HTTPException(status_code=422, detail=f"These fields cannot be null: {', '.join(null_fields)}")
    if "assigned_to" in changes:
        _ensure_user_exists(db, changes["assigned_to"])

    for field, value in changes.items():
        setattr(incident, field, value)

    db.commit()
    db.refresh(incident)
    return incident


@router.delete("/{incident_id}", status_code=204)
def delete_incident(
    incident_id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_role(models.Role.admin, models.Role.manager)),
):
    incident = _get_incident_or_404(db, incident_id)
    db.delete(incident)
    db.commit()
    return Response(status_code=204)
