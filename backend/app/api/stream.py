"""Server-Sent Events live feed, fed by Redis pub/sub (one channel per org)."""

from __future__ import annotations

import asyncio
import secrets
import time
from collections.abc import AsyncIterator

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from redis.asyncio import Redis

from app.deps import AuthDep, RedisDep, SessionDep
from app.pipeline import feed_channel

router = APIRouter(prefix="/stream", tags=["live"])

MAX_STREAMS_PER_USER = 5
PING_SECONDS = 15.0
LEASE_SECONDS = 45  # a stream's slot expires unless refreshed by its ping loop
MAX_STREAM_SECONDS = 600  # EventSource reconnects transparently; bounds leaked upstreams


async def _acquire_slot(redis: Redis, key: str, conn_id: str) -> bool:
    """Per-user concurrent-stream cap using expiring leases (a sorted set of conn_id -> expiry).
    Leases of connections whose cleanup never ran (killed proxy, crashed worker) simply expire."""
    now = time.time()
    await redis.zremrangebyscore(key, 0, now)
    if await redis.zcard(key) >= MAX_STREAMS_PER_USER:
        return False
    await redis.zadd(key, {conn_id: now + LEASE_SECONDS})
    await redis.expire(key, LEASE_SECONDS * 2)
    return True


@router.get("/events")
async def stream_events(
    request: Request, ctx: AuthDep, session: SessionDep, redis: RedisDep
) -> StreamingResponse:
    # FastAPI keeps the login check's session open until the response ends, up to 10 min here.
    await session.close()
    slot_key = f"hn:sse:{ctx.user_id}"
    conn_id = secrets.token_hex(8)
    if not await _acquire_slot(redis, slot_key, conn_id):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many open live streams")

    channel = feed_channel(ctx.org_id)  # tenant isolation: only ever the caller's org channel

    async def gen() -> AsyncIterator[bytes]:
        pubsub = redis.pubsub()
        await pubsub.subscribe(channel)
        loop = asyncio.get_running_loop()
        started = last_ping = loop.time()
        try:
            yield b"retry: 3000\n\n"
            while loop.time() - started < MAX_STREAM_SECONDS:
                if await request.is_disconnected():
                    break
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg and msg.get("type") == "message":
                    data: bytes = msg["data"]
                    # Payload is JSON (no raw newlines), so it is a single SSE data line.
                    yield b"event: event\ndata: " + data.replace(b"\n", b" ") + b"\n\n"
                elif loop.time() - last_ping > PING_SECONDS:
                    last_ping = loop.time()
                    await redis.zadd(slot_key, {conn_id: time.time() + LEASE_SECONDS})
                    yield b": ping\n\n"
        finally:
            await redis.zrem(slot_key, conn_id)
            await pubsub.unsubscribe(channel)
            await pubsub.aclose()  # type: ignore[no-untyped-call]

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-store, no-transform",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive",
        },
    )
