"""Alerts, detection rules, per-org alert delivery settings and attacker profiles."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator
from sqlalchemy import func, select

from app.deps import AdminDep, AuthDep, RedisDep, SessionDep
from app.ingest_schemas import EVENT_TYPES
from app.models import Alert, Attacker, DetectionRule, utcnow
from app.schemas import Page
from app.services.alerts import AlertSettings, org_settings, render_text, send_telegram
from app.services.detection import ensure_rules
from app.tenancy import audit, get_owned_or_404, scoped

router = APIRouter(tags=["detections"])

Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "acknowledged", "resolved"]
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")


# ---------------------------------------------------------------------------------- alerts


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    rule_key: str
    title: str  # contains attacker-controlled text (commands/paths); render as text
    severity: str
    status: str
    src_ip: str | None
    sensor_id: uuid.UUID | None
    count: int
    event_ids: list[Any]
    details: dict[str, Any]
    created_at: datetime
    last_seen_at: datetime
    notified_at: datetime | None


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: AlertStatus


@router.get("/alerts", response_model=Page[AlertOut])
async def list_alerts(
    ctx: AuthDep,
    session: SessionDep,
    status_: Annotated[AlertStatus | None, Query(alias="status")] = None,
    severity: Severity | None = None,
    before: datetime | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> Page[AlertOut]:
    q = scoped(Alert, ctx)
    if status_:
        q = q.where(Alert.status == status_)
    if severity:
        q = q.where(Alert.severity == severity)
    if before:
        q = q.where(Alert.created_at < before)
    rows = list(
        (await session.execute(q.order_by(Alert.created_at.desc()).limit(limit + 1))).scalars()
    )
    total = (
        await session.execute(
            select(func.count())
            .select_from(Alert)
            .where(Alert.org_id == ctx.org_id, Alert.status == "open")
        )
    ).scalar_one()
    nxt = rows[limit - 1].created_at.isoformat() if len(rows) > limit else None
    return Page[AlertOut](
        items=[AlertOut.model_validate(r) for r in rows[:limit]], next_cursor=nxt, total=int(total)
    )


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
async def update_alert(
    alert_id: uuid.UUID, body: AlertUpdate, ctx: AdminDep, session: SessionDep, request: Request
) -> AlertOut:
    alert = await get_owned_or_404(session, Alert, alert_id, ctx)
    old = alert.status
    alert.status = body.status
    if body.status != "open":
        alert.acknowledged_by = ctx.user_id
    audit(
        session,
        ctx,
        "alert.status",
        target_type="alert",
        target_id=alert.id,
        details={"from": old, "to": body.status},
        request=request,
    )
    await session.commit()
    return AlertOut.model_validate(alert)


# ----------------------------------------------------------------------------------- rules


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    key: str
    name: str
    description: str
    kind: str
    severity: str
    tag: str
    enabled: bool
    builtin: bool
    params: dict[str, Any]


Needle = Annotated[str, StringConstraints(min_length=2, max_length=100)]


class RuleParams(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_types: Annotated[list[str], Field(max_length=30)] | None = None
    count: Annotated[int, Field(ge=1, le=100_000)] | None = None
    window_minutes: Annotated[int, Field(ge=1, le=1440)] | None = None
    contains: Annotated[list[Needle], Field(max_length=50)] | None = None
    alert: bool | None = None

    @field_validator("event_types")
    @classmethod
    def _types(cls, v: list[str] | None) -> list[str] | None:
        if v is not None and not set(v) <= EVENT_TYPES:
            raise ValueError("unknown event type")
        return v


class RuleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    severity: Severity | None = None
    params: RuleParams | None = None


class RuleCreate(BaseModel):
    """Custom rules: substring matching only (no user-supplied regex => no ReDoS)."""

    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=100)]
    kind: Literal["threshold", "event_match", "pattern"]
    severity: Severity = "medium"
    tag: Annotated[str, StringConstraints(pattern=TAG_RE.pattern)] = "custom"
    params: RuleParams

    @field_validator("params")
    @classmethod
    def _complete(cls, p: RuleParams, info: Any) -> RuleParams:
        kind = info.data.get("kind")
        if kind == "pattern" and not p.contains:
            raise ValueError("pattern rules need params.contains")
        if kind in ("threshold", "event_match") and not p.event_types:
            raise ValueError(f"{kind} rules need params.event_types")
        if kind == "threshold" and not (p.count and p.window_minutes):
            raise ValueError("threshold rules need count and window_minutes")
        return p


@router.get("/rules", response_model=list[RuleOut])
async def list_rules(ctx: AuthDep, session: SessionDep) -> list[RuleOut]:
    rules = await ensure_rules(session, ctx.org_id)
    await session.commit()
    return [RuleOut.model_validate(r) for r in sorted(rules, key=lambda r: (not r.builtin, r.name))]


@router.post("/rules", response_model=RuleOut, status_code=status.HTTP_201_CREATED)
async def create_rule(
    body: RuleCreate, ctx: AdminDep, session: SessionDep, request: Request
) -> RuleOut:
    rule = DetectionRule(
        org_id=ctx.org_id,
        key=f"custom_{uuid.uuid4().hex[:10]}",
        name=body.name,
        description="Custom rule",
        kind=body.kind,
        severity=body.severity,
        tag=body.tag,
        enabled=True,
        builtin=False,
        params=body.params.model_dump(exclude_none=True),
    )
    session.add(rule)
    await session.flush()
    audit(
        session,
        ctx,
        "rule.create",
        target_type="rule",
        target_id=rule.id,
        details={"name": rule.name, "kind": rule.kind},
        request=request,
    )
    await session.commit()
    return RuleOut.model_validate(rule)


@router.patch("/rules/{rule_id}", response_model=RuleOut)
async def update_rule(
    rule_id: uuid.UUID, body: RuleUpdate, ctx: AdminDep, session: SessionDep, request: Request
) -> RuleOut:
    rule = await get_owned_or_404(session, DetectionRule, rule_id, ctx)
    changes: dict[str, Any] = {}
    if body.enabled is not None:
        rule.enabled = changes["enabled"] = body.enabled
    if body.severity is not None:
        rule.severity = changes["severity"] = body.severity
    if body.params is not None:
        new = body.params.model_dump(exclude_none=True)
        if rule.builtin:
            # Built-ins keep their vetted pattern set; only numeric/type knobs are tunable.
            new.pop("contains", None)
            if rule.kind == "pattern":
                new.pop("event_types", None)
        rule.params = {**rule.params, **new}
        changes["params"] = new
    audit(
        session,
        ctx,
        "rule.update",
        target_type="rule",
        target_id=rule.id,
        details={"key": rule.key, **changes},
        request=request,
    )
    await session.commit()
    return RuleOut.model_validate(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(
    rule_id: uuid.UUID, ctx: AdminDep, session: SessionDep, request: Request
) -> Response:
    rule = await get_owned_or_404(session, DetectionRule, rule_id, ctx)
    if rule.builtin:
        raise HTTPException(status.HTTP_409_CONFLICT, "Built-in rules can be disabled, not deleted")
    audit(
        session,
        ctx,
        "rule.delete",
        target_type="rule",
        target_id=rule.id,
        details={"name": rule.name},
        request=request,
    )
    await session.delete(rule)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- alert settings


@router.get("/org/alert-settings", response_model=AlertSettings)
async def get_alert_settings(ctx: AuthDep) -> AlertSettings:
    return org_settings(ctx.org)


@router.put("/org/alert-settings", response_model=AlertSettings)
async def put_alert_settings(
    body: AlertSettings, ctx: AdminDep, session: SessionDep, request: Request
) -> AlertSettings:
    ctx.org.alert_settings = body.model_dump(mode="json")
    audit(
        session,
        ctx,
        "alert_settings.update",
        target_type="org",
        target_id=ctx.org_id,
        details=body.model_dump(mode="json"),
        request=request,
    )
    session.add(ctx.org)
    await session.commit()
    return body


class TestResult(BaseModel):
    email: bool | None = None
    telegram: bool | None = None


@router.post("/org/alert-settings/test", response_model=TestResult)
async def test_alert_settings(ctx: AdminDep, redis: RedisDep) -> TestResult:
    from app.mailer import send_email
    from app.redis import rate_limit

    if not await rate_limit(redis, f"alert-test:{ctx.org_id}", 3, 300):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Test notifications rate limited")
    cfg = org_settings(ctx.org)
    fake = Alert(
        id=uuid.uuid4(),
        org_id=ctx.org_id,
        rule_key="test",
        title="Test notification",
        severity="low",
        status="open",
        src_ip="192.0.2.1",
        dedup_key="test",
        count=1,
        event_ids=[],
        details={},
        created_at=utcnow(),
        last_seen_at=utcnow(),
    )
    text = render_text(fake, ctx.org)
    out = TestResult()
    if cfg.email_enabled and cfg.emails:
        out.email = await send_email(
            [str(e) for e in cfg.emails], "[HoneyNest] Test notification", text
        )
    if cfg.telegram_enabled and cfg.telegram_chat_id:
        out.telegram = await send_telegram(cfg.telegram_chat_id, text)
    return out


# -------------------------------------------------------------------------------- attackers


class AttackerOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    ip: str
    first_seen: datetime
    last_seen: datetime
    event_count: int
    classifications: list[Any]
    country: str | None
    asn: int | None
    as_org: str | None
    abuse_score: int | None


@router.get("/attackers", response_model=list[AttackerOut])
async def list_attackers(
    ctx: AuthDep,
    session: SessionDep,
    classification: Annotated[str | None, Query(max_length=32)] = None,
    sort: Literal["last_seen", "event_count"] = "last_seen",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AttackerOut]:
    q = scoped(Attacker, ctx)
    order = Attacker.event_count.desc() if sort == "event_count" else Attacker.last_seen.desc()
    rows = list(
        (
            await session.execute(q.order_by(order).limit(2000 if classification else limit))
        ).scalars()
    )
    if classification:  # JSON containment differs per dialect; filter in Python (bounded)
        rows = [r for r in rows if classification in (r.classifications or [])][:limit]
    return [AttackerOut.model_validate(r) for r in rows]


@router.get("/attackers/{ip}", response_model=AttackerOut)
async def get_attacker(ip: str, ctx: AuthDep, session: SessionDep) -> AttackerOut:
    row = (
        await session.execute(scoped(Attacker, ctx).where(Attacker.ip == ip[:45]))
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    return AttackerOut.model_validate(row)
