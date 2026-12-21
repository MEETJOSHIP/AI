"""Audit trail. `record` adds a row to the caller's session; it is committed with the change it describes."""
from typing import Any, Optional

from fastapi import Request
from sqlalchemy.orm import Session

from backend import models


def client_ip(request: Optional[Request]) -> Optional[str]:
    if request is None or request.client is None:
        return None
    return request.client.host


def record(
    db: Session,
    action: str,
    *,
    actor: Optional[models.User] = None,
    actor_email: Optional[str] = None,
    target_type: Optional[str] = None,
    target_id: Any = None,
    detail: Optional[dict] = None,
    request: Optional[Request] = None,
) -> models.AuditLog:
    entry = models.AuditLog(
        actor_id=actor.id if actor else None,
        actor_email=(actor.email if actor else actor_email),
        action=action,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        detail=detail or {},
        ip=client_ip(request),
    )
    db.add(entry)
    return entry
