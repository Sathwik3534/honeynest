"""Request/response schemas for the user-facing API."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints, field_validator

from app.models import Role, SensorType

# Names are rendered in the UI and in shell one-liners, so keep them boring.
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")

Password = Annotated[str, StringConstraints(min_length=12, max_length=128)]
SafeName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _safe_name(v: str) -> str:
    if not SAFE_NAME_RE.match(v):
        raise ValueError("only letters, digits, space, dot, underscore and dash are allowed")
    return v


# ----------------------------------------------------------------------------------------- auth


class SignupIn(StrictModel):
    email: EmailStr
    password: Password
    org_name: SafeName

    _v_org = field_validator("org_name")(_safe_name)


class LoginIn(StrictModel):
    email: EmailStr
    password: Annotated[str, StringConstraints(min_length=1, max_length=128)]
    org_id: uuid.UUID | None = None


class VerifyEmailIn(StrictModel):
    token: Annotated[str, StringConstraints(min_length=10, max_length=128)]


class SwitchOrgIn(StrictModel):
    org_id: uuid.UUID


class OrgOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    slug: str
    plan: str
    is_demo: bool


class MembershipOut(BaseModel):
    org: OrgOut
    role: Role


class MeOut(BaseModel):
    id: uuid.UUID
    email: str
    email_verified: bool
    org: OrgOut
    role: Role
    orgs: list[MembershipOut]


# -------------------------------------------------------------------------------------- members


class InviteIn(StrictModel):
    email: EmailStr
    role: Role = Role.viewer


class InviteOut(BaseModel):
    id: uuid.UUID
    email: str
    role: Role
    expires_at: datetime
    # Only returned once, at creation. Email delivery is stubbed (logged / Mailpit in dev).
    accept_url: str | None = None


class AcceptInviteIn(StrictModel):
    token: Annotated[str, StringConstraints(min_length=10, max_length=128)]


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    role: Role
    joined_at: datetime


class RoleUpdateIn(StrictModel):
    role: Role


# -------------------------------------------------------------------------------------- sensors


class SensorCreateIn(StrictModel):
    name: SafeName
    type: SensorType

    _v_name = field_validator("name")(_safe_name)


class SensorUpdateIn(StrictModel):
    name: SafeName

    _v_name = field_validator("name")(_safe_name)


class SensorOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    type: SensorType
    key_id: str
    status: Literal["online", "offline", "never_seen"]
    last_seen_at: datetime | None
    last_ip: str | None
    sensor_version: str | None
    event_count: int
    created_at: datetime


class SensorCredentialsOut(BaseModel):
    """Returned only on create / rotate. The API key is never retrievable again."""

    sensor: SensorOut
    api_key: str
    docker_command: str
    compose_snippet: str


# ---------------------------------------------------------------------------------------- audit


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    actor_email: str | None
    action: str
    target_type: str | None
    target_id: str | None
    details: dict[str, Any]
    ip: str | None
    created_at: datetime


class Page[T](BaseModel):
    items: list[T]
    next_cursor: str | None = None
    total: int | None = Field(default=None)
