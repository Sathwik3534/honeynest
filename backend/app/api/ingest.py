"""Sensor ingestion endpoint: HMAC-authenticated, replay-protected, rate limited, batched.

Request headers:
    X-HN-Key-Id     public key id (from the sensor API key)
    X-HN-Timestamp  unix seconds; must be within HN_INGEST_MAX_CLOCK_SKEW_SECONDS
    X-HN-Nonce      16-64 url-safe chars, single use
    X-HN-Signature  hex HMAC-SHA256(secret, f"{timestamp}.{nonce}.".encode() + raw_body)

The signature is verified over the raw bytes *before* the body is parsed.
"""

from __future__ import annotations

import contextlib
import re
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import ValidationError
from pydantic_core import from_json
from sqlalchemy import insert, select, update

from app.config import get_settings
from app.deps import RedisDep, SessionDep, client_ip
from app.ingest_schemas import IngestBatch, IngestResult
from app.models import Event, Sensor, utcnow
from app.pipeline import enqueue_processing
from app.redis import claim_nonce, rate_limit_cost
from app.security import constant_time_equals, sensor_secret_for, sign_payload

router = APIRouter(prefix="/ingest", tags=["ingest"])

KEY_ID_RE = re.compile(r"^[a-f0-9]{24}$")
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
SIG_RE = re.compile(r"^[a-f0-9]{64}$")

SENSOR_FLUSH_SECONDS = 5

_UNAUTH = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid sensor credentials or signature")


@dataclass(frozen=True)
class SensorIdentity:
    id: uuid.UUID
    org_id: uuid.UUID
    type: str
    raw_body: bytes


async def authenticate_sensor(
    request: Request, session: SessionDep, redis: RedisDep
) -> SensorIdentity:
    s = get_settings()
    h = request.headers
    key_id, ts, nonce, sig = (
        h.get("x-hn-key-id", ""),
        h.get("x-hn-timestamp", ""),
        h.get("x-hn-nonce", ""),
        h.get("x-hn-signature", "").lower(),
    )
    if not (
        KEY_ID_RE.match(key_id) and NONCE_RE.match(nonce) and SIG_RE.match(sig) and ts.isdigit()
    ):
        raise _UNAUTH
    if abs(time.time() - int(ts)) > s.ingest_max_clock_skew_seconds:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Timestamp outside allowed skew")

    body = await request.body()
    expected = sign_payload(sensor_secret_for(key_id), ts, nonce, body)
    # The secret is derived from key_id, so we can verify *before* touching the database: forged
    # requests for random key ids cost one HMAC, not a query.
    if not constant_time_equals(expected, sig):
        raise _UNAUTH
    row = (
        await session.execute(
            select(Sensor.id, Sensor.org_id, Sensor.type).where(Sensor.key_id == key_id)
        )
    ).first()
    if row is None:  # rotated or deleted sensor
        raise _UNAUTH
    if not await claim_nonce(redis, key_id, nonce, ttl_seconds=2 * s.ingest_max_clock_skew_seconds):
        raise HTTPException(status.HTTP_409_CONFLICT, "Replayed request")
    return SensorIdentity(id=row[0], org_id=row[1], type=str(row[2].value), raw_body=body)


SensorDep = Annotated[SensorIdentity, Depends(authenticate_sensor)]


def _event_time(ts: datetime | None, now: datetime, skew: int) -> datetime:
    """Trust sensor clocks only within reason; otherwise use server receive time."""
    if ts is None:
        return now
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=UTC)
    if ts > now + timedelta(seconds=skew) or ts < now - timedelta(hours=24):
        return now
    return ts


@router.post("/events", response_model=IngestResult, status_code=status.HTTP_202_ACCEPTED)
async def ingest_events(
    sensor: SensorDep, request: Request, session: SessionDep, redis: RedisDep
) -> IngestResult:
    s = get_settings()
    try:
        batch = IngestBatch.model_validate(from_json(sensor.raw_body or b"{}"))
    except ValidationError as exc:
        errors = [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()[:10]]
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, errors) from None
    except ValueError:  # after ValidationError, which is a subclass
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Body must be JSON") from None

    n = len(batch.events)
    if n and not await rate_limit_cost(redis, f"ingest:{sensor.id}", n, s.ingest_rate_per_minute):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Sensor rate limit exceeded",
            headers={"Retry-After": "30"},
        )

    now = utcnow()
    rows: list[dict[str, Any]] = [
        {
            **e.model_dump(exclude={"ts"}),
            "ts": _event_time(e.ts, now, s.ingest_max_clock_skew_seconds),
            "received_at": now,
            "org_id": sensor.org_id,
            "sensor_id": sensor.id,
            "sensor_type": sensor.type,
            "tags": [],
            "enriched": False,
        }
        for e in batch.events
    ]
    ids: list[int] = []
    if rows:
        result = await session.execute(insert(Event).returning(Event.id), rows)
        ids = [int(i) for i in result.scalars()]
    # Sensor stats are a hot row: updating it on every batch serialises concurrent ingests on its
    # row lock. Counts accumulate in Redis and are flushed at most every few seconds per sensor.
    pending_key = f"sensor-pending:{sensor.id}"
    if n:
        await redis.incrby(pending_key, n)
    if await redis.set(f"sensor-flush:{sensor.id}", b"1", nx=True, ex=SENSOR_FLUSH_SECONDS):
        flushed = int(await redis.getdel(pending_key) or 0)
        await session.execute(
            update(Sensor)
            .where(Sensor.id == sensor.id)
            .values(
                last_seen_at=now,
                last_ip=client_ip(request),
                sensor_version=batch.sensor_version,
                event_count=Sensor.event_count + flushed,
            )
        )
    await session.commit()
    if ids:
        await enqueue_processing(ids)
    return IngestResult(accepted=n)


@router.post("/heartbeat", response_model=IngestResult, status_code=status.HTTP_202_ACCEPTED)
async def heartbeat(sensor: SensorDep, request: Request, session: SessionDep) -> IngestResult:
    version = None
    with contextlib.suppress(ValueError, AttributeError):
        version = str(from_json(sensor.raw_body or b"{}").get("sensor_version", ""))[:32] or None
    await session.execute(
        update(Sensor)
        .where(Sensor.id == sensor.id)
        .values(last_seen_at=utcnow(), last_ip=client_ip(request), sensor_version=version)
    )
    await session.commit()
    return IngestResult(accepted=0)
