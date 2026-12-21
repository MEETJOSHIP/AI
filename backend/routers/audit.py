from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from backend import models, schemas
from backend.auth import require_role
from backend.database import get_db

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("/", response_model=schemas.AuditPage)
def list_audit_logs(
    action: Optional[str] = Query(default=None, max_length=64),
    actor: Optional[str] = Query(default=None, max_length=320, description="Filter by actor email (exact)"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_role(models.Role.admin, models.Role.manager)),
):
    q = db.query(models.AuditLog)
    if action:
        q = q.filter(models.AuditLog.action == action)
    if actor:
        q = q.filter(models.AuditLog.actor_email == actor.strip().lower())
    total = q.count()
    items = q.order_by(models.AuditLog.created_at.desc(), models.AuditLog.id.desc()).offset(offset).limit(limit).all()
    actions = [a for (a,) in db.query(models.AuditLog.action).distinct().order_by(models.AuditLog.action)]
    return {"items": items, "total": total, "limit": limit, "offset": offset, "actions": actions}
