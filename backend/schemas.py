import ipaddress
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from backend.models import AlertStatus, Role, Severity, Status


def _utc(v: Optional[datetime]) -> Optional[datetime]:
    # SQLite and pre-existing "timestamp without time zone" columns return naive values;
    # they are stored as UTC, so label them as such or browsers read them as local time.
    if v is None:
        return None
    return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v


# ---- Auth ----

class UserCreate(BaseModel):
    # Role is intentionally NOT accepted here: public sign-up always gets the default role,
    # otherwise anyone could register themselves as admin.
    email: EmailStr
    password: str = Field(min_length=8)
    full_name: str = Field(min_length=1, max_length=120)

    @field_validator("password")
    @classmethod
    def password_fits_bcrypt(cls, v: str) -> str:
        if len(v.encode("utf-8")) > 72:
            raise ValueError("Password must be at most 72 bytes")
        return v

    @field_validator("full_name")
    @classmethod
    def strip_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Full name cannot be blank")
        return v


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    email: EmailStr
    full_name: str
    role: Role


class SessionOut(UserOut):
    # Echo this in the X-CSRF-Token header on POST/PATCH/DELETE made with the session cookie
    csrf_token: Optional[str] = None


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    csrf_token: str


# ---- Incidents ----

class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    severity: Severity = Severity.medium
    assigned_to: Optional[uuid.UUID] = None


class IncidentUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=5000)
    severity: Optional[Severity] = None
    status: Optional[Status] = None
    assigned_to: Optional[uuid.UUID] = None  # explicit null = unassign


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    title: str
    description: str
    severity: Severity
    status: Status
    assigned_to: Optional[uuid.UUID]
    created_at: datetime
    updated_at: datetime

    @field_validator("created_at", "updated_at")
    @classmethod
    def ensure_utc(cls, v: datetime) -> datetime:
        return _utc(v)


class IncidentPage(BaseModel):
    items: list[IncidentOut]
    total: int
    limit: int
    offset: int


class IncidentSummary(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    total: int = 0


# ---- Users ----

class RoleUpdate(BaseModel):
    role: Role


# ---- Attack simulator ----

class SimulationRequest(BaseModel):
    scenario: str = Field(min_length=1, max_length=50)
    create_incident: bool = False


# ---- Copilot ----

class CopilotQuestion(BaseModel):
    question: str = Field(min_length=1, max_length=500)


class CopilotAnswer(BaseModel):
    answer: str
    engine: Literal["claude", "rule-based"]
    model: Optional[str] = None
    notice: Optional[str] = None


# ---- SOC ----

_EVENT_TYPE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,47}$")
_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")


class IngestEvent(BaseModel):
    """One event pushed by an external sensor (EDR, IDS, firewall, ...)."""
    model_config = ConfigDict(extra="forbid")

    event_type: str = Field(min_length=1, max_length=48, description="e.g. edr.process_blocked")
    source: str = Field(min_length=1, max_length=64, description="Sensor name, e.g. crowdstrike")
    severity: Severity = Severity.low
    message: str = Field(min_length=1, max_length=500)
    src_ip: Optional[str] = None
    username: Optional[str] = Field(default=None, max_length=320)
    technique: Optional[str] = Field(default=None, description="MITRE ATT&CK id, e.g. T1059 or T1059.001")

    @field_validator("event_type")
    @classmethod
    def check_event_type(cls, v: str) -> str:
        if not _EVENT_TYPE.match(v):
            raise ValueError("event_type must be lowercase letters, digits, '.', '_' or '-'")
        return v

    @field_validator("src_ip")
    @classmethod
    def check_ip(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else str(ipaddress.ip_address(v.strip()))

    @field_validator("technique")
    @classmethod
    def check_technique(cls, v: Optional[str]) -> Optional[str]:
        if v is not None and not _TECHNIQUE.match(v):
            raise ValueError("technique must look like T1059 or T1059.001")
        return v


class AlertUpdate(BaseModel):
    status: AlertStatus


# ---- NOC ----

_HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=100)
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    zone: Literal["local", "internet", "saas"] = "internet"
    kind: Literal["service", "web", "database", "dns", "api"] = "service"

    @field_validator("name")
    @classmethod
    def strip_name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name cannot be blank")
        return v

    @field_validator("host")
    @classmethod
    def check_host(cls, v: str) -> str:
        v = v.strip()
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            pass
        if not _HOSTNAME.match(v):
            raise ValueError("host must be an IP address or a hostname")
        return v.lower()


# ---- Audit ----

class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    actor_email: Optional[str]
    action: str
    target_type: Optional[str]
    target_id: Optional[str]
    detail: dict[str, Any]
    ip: Optional[str]

    @field_validator("created_at")
    @classmethod
    def ensure_utc(cls, v: datetime) -> datetime:
        return _utc(v)


class AuditPage(BaseModel):
    items: list[AuditOut]
    total: int
    limit: int
    offset: int
    actions: list[str]
