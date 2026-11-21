"""Alert notification: per-org settings, email + Telegram delivery, storm throttling."""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Sequence
from typing import Annotated, Literal

import httpx
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.mailer import send_email
from app.models import Alert, Org, Sensor, utcnow

log = logging.getLogger("honeynest.alerts")

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MAX_NOTIFICATIONS_PER_HOUR = 30
TELEGRAM_CHAT_RE = re.compile(r"^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$")


class AlertSettings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email_enabled: bool = False
    emails: Annotated[list[EmailStr], Field(max_length=10)] = Field(default_factory=list)
    telegram_enabled: bool = False
    telegram_chat_id: str | None = None
    min_severity: Severity = "high"

    @field_validator("telegram_chat_id")
    @classmethod
    def _chat(cls, v: str | None) -> str | None:
        if v in (None, ""):
            return None
        if not TELEGRAM_CHAT_RE.match(v):
            raise ValueError("must be a numeric chat id or @channelname")
        return v


def org_settings(org: Org) -> AlertSettings:
    try:
        return AlertSettings.model_validate(org.alert_settings or {})
    except ValueError:
        return AlertSettings()


def render_text(alert: Alert, org: Org) -> str:
    """Plain text only. Values (IPs, commands) may be attacker-controlled; no markup parsing."""
    s = get_settings()
    return (
        f"[HoneyNest] {alert.severity.upper()} alert in {org.name}\n"
        f"{alert.title}\n"
        f"Source IP: {alert.src_ip or '-'}\n"
        f"Rule: {alert.rule_key}  Events: {alert.count}\n"
        f"Time: {alert.created_at.isoformat()}\n"
        f"Open: {s.app_url}/alerts\n"
    )


async def send_telegram(chat_id: str, text: str, client: httpx.AsyncClient | None = None) -> bool:
    token = get_settings().telegram_bot_token
    if token is None:
        return False
    own = client is None
    client = client or httpx.AsyncClient(timeout=5.0)
    try:
        # Fixed host; no parse_mode, so attacker strings can't inject Markdown/HTML formatting.
        r = await client.post(
            f"https://api.telegram.org/bot{token.get_secret_value()}/sendMessage",
            json={"chat_id": chat_id, "text": text[:4000], "disable_web_page_preview": True},
        )
        return r.status_code == 200
    except httpx.HTTPError as exc:
        log.warning("telegram delivery failed: %s", type(exc).__name__)  # never log the token URL
        return False
    finally:
        if own:
            await client.aclose()


async def _throttled(redis: Redis, org_id: uuid.UUID) -> bool:
    key = f"alert-notify:{org_id}:{int(utcnow().timestamp() // 3600)}"
    n = await redis.incr(key)
    await redis.expire(key, 3700)
    return int(n) > MAX_NOTIFICATIONS_PER_HOUR


async def deliver(session: AsyncSession, redis: Redis, alert_id: uuid.UUID) -> dict[str, bool]:
    row = (
        await session.execute(
            select(Alert, Org).join(Org, Org.id == Alert.org_id).where(Alert.id == alert_id)
        )
    ).first()
    if row is None:
        return {}
    alert, org = row
    if alert.notified_at is not None:
        return {}
    cfg = org_settings(org)
    if SEVERITY_RANK.get(alert.severity, 0) < SEVERITY_RANK[cfg.min_severity]:
        return {}
    if not (cfg.email_enabled or cfg.telegram_enabled):
        return {}
    if await _throttled(redis, org.id):
        log.warning("alert notifications throttled for org %s", org.id)
        return {"throttled": True}
    text = render_text(alert, org)
    result: dict[str, bool] = {}
    if cfg.email_enabled and cfg.emails:
        result["email"] = await send_email(
            [str(e) for e in cfg.emails], f"[HoneyNest] {alert.severity}: {alert.title}", text
        )
    if cfg.telegram_enabled and cfg.telegram_chat_id:
        result["telegram"] = await send_telegram(cfg.telegram_chat_id, text)
    alert.notified_at = utcnow()
    await session.commit()
    return result


async def sensor_offline_alerts(session: AsyncSession, sensors: Sequence[Sensor]) -> list[Alert]:
    """Create one alert per sensor that just went offline. Caller commits, then notifies."""
    created = []
    for s in sensors:
        a = Alert(
            id=uuid.uuid4(),
            org_id=s.org_id,
            rule_id=None,
            rule_key="sensor_offline",
            title=f"Sensor {s.name} went offline",
            severity="medium",
            status="open",
            src_ip=None,
            sensor_id=s.id,
            dedup_key=f"sensor_offline:{s.id}",
            count=1,
            event_ids=[],
            details={},
            created_at=utcnow(),
            last_seen_at=utcnow(),
        )
        session.add(a)
        created.append(a)
    await session.flush()
    return created
