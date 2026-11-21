"""Shared Redis client + small helpers (rate limiting, replay protection)."""

from __future__ import annotations

import time

from redis.asyncio import Redis

from app.config import get_settings

_redis: Redis | None = None


def get_redis() -> Redis:
    global _redis
    if _redis is None:
        _redis = Redis.from_url(get_settings().redis_url, decode_responses=False)
    return _redis


def set_redis(client: Redis | None) -> None:
    """Override the client (tests use fakeredis)."""
    global _redis
    _redis = client


async def rate_limit(redis: Redis, key: str, limit: int, window_seconds: int = 60) -> bool:
    """Fixed-window counter. Returns True if the request is allowed."""
    bucket = int(time.time() // window_seconds)
    rkey = f"rl:{key}:{bucket}"
    pipe = redis.pipeline()
    pipe.incr(rkey)
    pipe.expire(rkey, window_seconds + 1)
    count, _ = await pipe.execute()
    return int(count) <= limit


async def rate_limit_cost(
    redis: Redis, key: str, cost: int, limit: int, window_seconds: int = 60
) -> bool:
    """Like rate_limit but consumes ``cost`` units (e.g. events in a batch)."""
    bucket = int(time.time() // window_seconds)
    rkey = f"rl:{key}:{bucket}"
    pipe = redis.pipeline()
    pipe.incrby(rkey, cost)
    pipe.expire(rkey, window_seconds + 1)
    count, _ = await pipe.execute()
    return int(count) <= limit


async def claim_nonce(redis: Redis, scope: str, nonce: str, ttl_seconds: int) -> bool:
    """Returns True the first time a nonce is seen within ttl (replay protection)."""
    return bool(await redis.set(f"nonce:{scope}:{nonce}", b"1", nx=True, ex=ttl_seconds))
