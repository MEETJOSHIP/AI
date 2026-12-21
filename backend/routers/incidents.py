import uuid
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend import models, schemas
from backend.database import get_db
from backend.auth import get_current_user, require_role
from backend.services import audit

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


def _jsonable(value):
    if isinstance(value, uuid.UUID):
        return str(value)
    return getattr(value, "value", value)


@router.get("/", response_model=schemas.IncidentPage)
def list_incidents(
    status: Optional[models.Status] = None,
    severity: Optional[models.Severity] = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    query = db.query(models.Incident)
    if status:
        query = query.filter(models.Incident.status == status)
    if severity:
        query = query.filter(models.Incident.severity == severity)
    total = query.count()
    # id as a tie-breaker keeps pages stable when timestamps are equal
    items = (query.order_by(models.Incident.created_at.desc(), models.Incident.id)
             .offset(offset).limit(limit).all())
    return {"items": items, "total": total, "limit": limit, "offset": offset}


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
    request: Request,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    _ensure_user_exists(db, payload.assigned_to)
    incident = models.Incident(**payload.model_dump())
    db.add(incident)
    db.flush()
    audit.record(db, "incident.created", actor=current_user, target_type="incident", target_id=incident.id,
                 detail={"title": incident.title, "severity": incident.severity.value}, request=request)
    db.commit()
    db.refresh(incident)
    return incident


@router.patch("/{incident_id}", response_model=schemas.IncidentOut)
def update_incident(
    incident_id: uuid.UUID,
    payload: schemas.IncidentUpdate,
    request: Request,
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

    diff = {}
    for field, value in changes.items():
        old = getattr(incident, field)
        if old != value:
            diff[field] = {"from": _jsonable(old), "to": _jsonable(value)}
        setattr(incident, field, value)

    if diff:
        audit.record(db, "incident.updated", actor=current_user, target_type="incident", target_id=incident.id,
                     detail={"title": incident.title, "changes": diff}, request=request)
    db.commit()
    db.refresh(incident)
    return incident


@router.delete("/{incident_id}", status_code=204)
def delete_incident(
    incident_id: uuid.UUID,
    request: Request,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_role(models.Role.admin, models.Role.manager)),
):
    incident = _get_incident_or_404(db, incident_id)
    audit.record(db, "incident.deleted", actor=current_user, target_type="incident", target_id=incident.id,
                 detail={"title": incident.title, "severity": incident.severity.value}, request=request)
    db.delete(incident)
    db.commit()
    return Response(status_code=204)
