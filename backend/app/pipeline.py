"""Post-ingestion pipeline: enrich -> detect -> publish to the live feed.

Ingestion commits raw events and hands their ids to the worker (``enqueue_processing``). The worker
calls ``process_events`` which is plain async code, so tests drive it directly without Celery.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from pydantic_core import to_json
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Event, Sensor

log = logging.getLogger("honeynest.pipeline")

# Extension points filled by later phases (enrichment, detection). Each receives the session and
# the loaded events and may mutate them; detection hooks may also create alerts.
EventHook = Callable[[AsyncSession, Redis, list[Event]], Awaitable[None]]
_hooks: list[EventHook] = []


def register_hook(hook: EventHook) -> None:
    if hook not in _hooks:
        _hooks.append(hook)


def feed_channel(org_id: uuid.UUID | str) -> str:
    return f"hn:feed:{org_id}"


def event_to_feed(event: Event, sensor_name: str | None = None) -> dict[str, Any]:
    """Compact JSON for the live feed. Values are attacker-controlled; rendered as text only."""
    return {
        "kind": "event",
        "id": event.id,
        "ts": event.ts.isoformat(),
        "sensor_id": str(event.sensor_id),
        "sensor_name": sensor_name,
        "sensor_type": event.sensor_type,
        "event_type": event.event_type,
        "src_ip": event.src_ip,
        "session_id": event.session_id,
        "username": event.username,
        "password": event.password,
        "command": (event.command or "")[:300] or None,
        "http_method": event.http_method,
        "http_path": (event.http_path or "")[:300] or None,
        "country": event.country,
        "city": event.city,
        "lat": event.lat,
        "lon": event.lon,
        "asn": event.asn,
        "as_org": event.as_org,
        "tags": event.tags or [],
    }


async def publish(redis: Redis, org_id: uuid.UUID, payload: dict[str, Any]) -> None:
    await redis.publish(feed_channel(org_id), to_json(payload))


async def process_events(session: AsyncSession, redis: Redis, event_ids: Sequence[int]) -> int:
    if not event_ids:
        return 0
    events = list(
        (await session.execute(select(Event).where(Event.id.in_(list(event_ids))))).scalars()
    )
    for hook in _hooks:
        try:
            await hook(session, redis, events)
        except Exception:  # a failing enricher must not drop the live feed
            log.exception("pipeline hook %s failed", getattr(hook, "__name__", hook))
            await session.rollback()
            session.info.pop("after_commit", None)
            events = list(
                (
                    await session.execute(select(Event).where(Event.id.in_(list(event_ids))))
                ).scalars()
            )
    await session.commit()
    for callback in session.info.pop("after_commit", []):
        try:
            await callback()
        except Exception:
            log.exception("post-commit callback failed")

    sensor_ids = {e.sensor_id for e in events}
    names = dict(
        (await session.execute(select(Sensor.id, Sensor.name).where(Sensor.id.in_(sensor_ids))))
        .tuples()
        .all()
    )
    for e in sorted(events, key=lambda e: (e.ts, e.id)):
        await publish(redis, e.org_id, event_to_feed(e, names.get(e.sensor_id)))
    return len(events)


# ------------------------------------------------------------------------------ enqueue hook

Enqueuer = Callable[[list[int]], Awaitable[None]]


async def _celery_enqueue(event_ids: list[int]) -> None:
    from app.worker import process_events_task

    # kombu publishing is blocking I/O; keep it off the event loop.
    await asyncio.to_thread(process_events_task.delay, event_ids)


_enqueuer: Enqueuer = _celery_enqueue


def set_enqueuer(fn: Enqueuer | None) -> None:
    global _enqueuer
    _enqueuer = fn or _celery_enqueue


async def enqueue_processing(event_ids: list[int]) -> None:
    try:
        await _enqueuer(event_ids)
    except Exception:  # events are already durable; a broker hiccup must not fail ingestion
        log.exception("failed to enqueue %d events for processing", len(event_ids))
