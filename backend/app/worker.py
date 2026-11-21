"""Celery worker: event processing + periodic maintenance.

Tasks are thin sync wrappers that run async service code on one long-lived event loop per worker
process (so the SQLAlchemy/asyncpg pool and Redis client stay bound to a single loop).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Coroutine
from typing import Any, TypeVar

from celery import Celery

from app.config import get_settings

log = logging.getLogger("honeynest.worker")
T = TypeVar("T")

celery_app = Celery("honeynest", broker=get_settings().redis_url)
celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],  # never pickle
    task_acks_late=True,
    worker_prefetch_multiplier=8,
    task_ignore_result=True,
    broker_connection_retry_on_startup=True,
    beat_schedule={
        "sensor-status-sweep": {"task": "honeynest.sensor_status_sweep", "schedule": 60.0},
        "retention": {"task": "honeynest.enforce_retention", "schedule": 3600.0},
    },
)

_runner: asyncio.Runner | None = None


def run_async[T](coro: Coroutine[Any, Any, T]) -> T:
    global _runner
    if _runner is None:
        _runner = asyncio.Runner()
    return _runner.run(coro)


async def _process(ids: list[int]) -> int:
    from app.db import get_sessionmaker
    from app.pipeline import process_events
    from app.redis import get_redis

    async with get_sessionmaker()() as session:
        return await process_events(session, get_redis(), ids)


@celery_app.task(name="honeynest.process_events", max_retries=3, default_retry_delay=5)
def process_events_task(event_ids: list[int]) -> int:
    return run_async(_process([int(i) for i in event_ids][:1000]))


@celery_app.task(name="honeynest.deliver_alert", max_retries=3, default_retry_delay=30)
def deliver_alert_task(alert_id: str) -> dict[str, bool]:
    async def run() -> dict[str, bool]:
        import uuid

        from app.db import get_sessionmaker
        from app.redis import get_redis
        from app.services.alerts import deliver

        async with get_sessionmaker()() as session:
            return await deliver(session, get_redis(), uuid.UUID(alert_id))

    return run_async(run())


async def _enqueue_delivery(alert_id: Any) -> None:
    deliver_alert_task.delay(str(alert_id))


def _configure_worker() -> None:
    from app import services  # noqa: F401  (registers pipeline hooks)
    from app.services.detection import set_alert_sink

    set_alert_sink(_enqueue_delivery)


_configure_worker()


@celery_app.task(name="honeynest.sensor_status_sweep")
def sensor_status_sweep() -> int:
    from app.services.maintenance import sweep_sensor_status

    return run_async(sweep_sensor_status())


@celery_app.task(name="honeynest.enforce_retention")
def enforce_retention() -> int:
    from app.services.maintenance import enforce_retention as run

    return run_async(run())
