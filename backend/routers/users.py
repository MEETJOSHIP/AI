import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from backend import models, schemas
from backend.auth import get_current_user, require_role
from backend.database import get_db
from backend.services import audit, detection

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("/", response_model=List[schemas.UserOut])
def list_users(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_user),
):
    """All users — used for the incident assignee picker and the admin page."""
    return db.query(models.User).order_by(models.User.full_name).all()


@router.patch("/{user_id}/role", response_model=schemas.UserOut)
def update_role(
    user_id: uuid.UUID,
    payload: schemas.RoleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(require_role(models.Role.admin)),
):
    user = db.get(models.User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if user.role == models.Role.admin and payload.role != models.Role.admin:
        admins = db.query(models.User).filter(models.User.role == models.Role.admin).count()
        if admins <= 1:
            raise HTTPException(status_code=400, detail="Cannot remove the last admin")

    old_role = user.role
    user.role = payload.role
    if old_role != payload.role:
        audit.record(db, "user.role_changed", actor=current_user, target_type="user", target_id=user.id,
                     detail={"email": user.email, "old_role": old_role.value, "new_role": payload.role.value}, request=request)
        detection.record_event(
            db, detection.ROLE_CHANGED, severity=models.Severity.medium, src_ip=audit.client_ip(request),
            username=user.email, message=f"{current_user.email} changed {user.email} from {old_role.value} to {payload.role.value}",
            detail={"old_role": old_role.value, "new_role": payload.role.value, "changed_by": current_user.email},
            commit=False,
        )
    db.commit()
    db.refresh(user)
    return user
