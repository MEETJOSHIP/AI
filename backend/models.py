import uuid
import enum
from datetime import datetime, timezone

from sqlalchemy import JSON, Column, DateTime, Enum, Float, ForeignKey, Integer, String, Uuid
from sqlalchemy.orm import relationship

from backend.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _enum(enum_cls):
    # Stored as VARCHAR (not a native PostgreSQL ENUM type) so migrations stay portable
    # between PostgreSQL and SQLite and adding a value never needs an ALTER TYPE.
    return Enum(enum_cls, native_enum=False, length=32, validate_strings=True)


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


class AlertStatus(str, enum.Enum):
    open = "open"
    acknowledged = "acknowledged"


class User(Base):
    __tablename__ = "users"

    # sqlalchemy.Uuid maps to native UUID on PostgreSQL and CHAR(32) elsewhere (e.g. SQLite for tests)
    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String, nullable=False)
    role = Column(_enum(Role), default=Role.soc_analyst, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    incidents = relationship("Incident", back_populates="assignee")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Uuid, primary_key=True, default=uuid.uuid4)
    title = Column(String, nullable=False)
    description = Column(String, default="", nullable=False)
    severity = Column(_enum(Severity), default=Severity.medium, nullable=False)
    status = Column(_enum(Status), default=Status.open, nullable=False)
    assigned_to = Column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    assignee = relationship("User", back_populates="incidents")


class AuditLog(Base):
    """Who did what, when, from where. Written in the same transaction as the change it records."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    actor_id = Column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_email = Column(String(320), nullable=True)
    action = Column(String(64), nullable=False, index=True)
    target_type = Column(String(32), nullable=True)
    target_id = Column(String(64), nullable=True)
    detail = Column(JSON, nullable=False, default=dict)
    ip = Column(String(64), nullable=True)


class SecurityEvent(Base):
    """Raw security telemetry: the API's own auth activity plus events pushed by external sensors."""
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    source = Column(String(64), nullable=False)
    severity = Column(_enum(Severity), default=Severity.low, nullable=False)
    src_ip = Column(String(64), nullable=True, index=True)
    username = Column(String(320), nullable=True, index=True)
    message = Column(String(500), nullable=False, default="")
    technique = Column(String(16), nullable=True)
    detail = Column(JSON, nullable=False, default=dict)


class Alert(Base):
    """Raised by a detection rule. Repeats of the same activity update one open alert (dedup_key)."""
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    last_seen_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    rule = Column(String(64), nullable=False, index=True)
    title = Column(String(300), nullable=False)
    severity = Column(_enum(Severity), nullable=False)
    technique = Column(String(16), nullable=True)
    source = Column(String(64), nullable=False)
    src_ip = Column(String(64), nullable=True)
    username = Column(String(320), nullable=True)
    event_count = Column(Integer, nullable=False, default=1)
    status = Column(_enum(AlertStatus), nullable=False, default=AlertStatus.open)
    dedup_key = Column(String(200), nullable=False, index=True)
    acknowledged_by = Column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class MonitoredTarget(Base):
    """A host:port the NOC checks for TCP reachability and latency."""
    __tablename__ = "monitored_targets"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False, unique=True)
    host = Column(String(253), nullable=False)
    port = Column(Integer, nullable=False)
    zone = Column(String(32), nullable=False, default="internet")
    kind = Column(String(32), nullable=False, default="service")
    last_status = Column(String(16), nullable=True)
    last_latency_ms = Column(Float, nullable=True)
    last_error = Column(String(200), nullable=True)
    last_checked_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class ScanRun(Base):
    """One DevSecOps scan (dependency vulnerabilities + secrets) and its stored result."""
    __tablename__ = "scan_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    started_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(16), nullable=False, default="running")
    result = Column(JSON, nullable=True)
    error = Column(String(500), nullable=True)
    triggered_by = Column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
