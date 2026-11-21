"""Periodic jobs: sensor online/offline transitions and per-plan data retention."""

from __future__ import annotations

import logging
from datetime import timedelta

from sqlalchemy import delete, select

from app.config import get_settings
from app.db import get_sessionmaker
from app.models import AuditLog, Event, Invite, Org, RefreshToken, Sensor, utcnow
from app.pipeline import publish
from app.plans import PLANS
from app.redis import get_redis
from app.services.alerts import sensor_offline_alerts
from app.services.detection import alert_to_feed, announce

log = logging.getLogger("honeynest.maintenance")


async def sweep_sensor_status() -> int:
    """Announce sensors that just went offline (last heartbeat crossed the threshold during the
    previous sweep window) so dashboards can update without polling."""
    s = get_settings()
    now = utcnow()
    threshold = now - timedelta(seconds=s.sensor_offline_after_seconds)
    window_start = threshold - timedelta(seconds=60)
    redis = get_redis()
    async with get_sessionmaker()() as session:
        rows = (
            (
                await session.execute(
                    select(Sensor).where(
                        Sensor.last_seen_at < threshold, Sensor.last_seen_at >= window_start
                    )
                )
            )
            .scalars()
            .all()
        )
        for sensor in rows:
            await publish(
                redis,
                sensor.org_id,
                {
                    "kind": "sensor_status",
                    "sensor_id": str(sensor.id),
                    "name": sensor.name,
                    "status": "offline",
                    "last_seen_at": sensor.last_seen_at.isoformat()
                    if sensor.last_seen_at
                    else None,
                },
            )
        alerts = await sensor_offline_alerts(session, list(rows))
        await session.commit()
        await announce(redis, [(a.org_id, alert_to_feed(a), a.id) for a in alerts])
    return len(rows)


async def enforce_retention() -> int:
    """Delete events older than each org's plan retention (Timescale's policy is the hard cap)."""
    deleted = 0
    async with get_sessionmaker()() as session:
        orgs = (await session.execute(select(Org.id, Org.plan))).all()
        for org_id, plan in orgs:
            days = PLANS.get(plan, PLANS["free"]).retention_days
            res = await session.execute(
                delete(Event).where(
                    Event.org_id == org_id, Event.ts < utcnow() - timedelta(days=days)
                )
            )
            deleted += res.rowcount or 0  # type: ignore[attr-defined]
        now = utcnow()
        await session.execute(delete(RefreshToken).where(RefreshToken.expires_at < now))
        await session.execute(delete(Invite).where(Invite.expires_at < now - timedelta(days=30)))
        await session.execute(
            delete(AuditLog).where(AuditLog.created_at < now - timedelta(days=400))
        )
        await session.commit()
    log.info("retention removed %d events", deleted)
    return deleted
