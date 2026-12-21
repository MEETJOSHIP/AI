import uuid
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from backend.models import Role, Severity, Status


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


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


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
        # SQLite and pre-existing "timestamp without time zone" columns return naive values;
        # they are stored as UTC, so label them as such or browsers read them as local time.
        return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v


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
    engine: str
