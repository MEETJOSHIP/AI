import uuid
import enum
from datetime import datetime, timezone

from sqlalchemy import Column, String, DateTime, Enum, ForeignKey, Uuid
from sqlalchemy.orm import relationship

from backend.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Role(str, enum.Enum):
    admin = "admin"
    soc_analyst = "soc_analyst"
    noc_engineer = "noc_engineer"
    cloud_engineer = "cloud_engineer"
    manager = "manager"


class Severity(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class Status(str, enum.Enum):
    open = "open"
    investigating = "investigating"
    resolved = "resolved"


class User(Base):
    __tablename__ = "users"

    # sqlalchemy.Uuid maps to native UUID on PostgreSQL and CHAR(32) elsewhere (e.g. SQLite for tests)
    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String, nullable=False)
    role = Column(Enum(Role), default=Role.soc_analyst, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    incidents = relationship("Incident", back_populates="assignee")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    title = Column(String, nullable=False)
    description = Column(String, default="", nullable=False)
    severity = Column(Enum(Severity), default=Severity.medium, nullable=False)
    status = Column(Enum(Status), default=Status.open, nullable=False)
    assigned_to = Column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    assignee = relationship("User", back_populates="incidents")
