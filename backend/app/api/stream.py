"""Server-Sent Events live feed, fed by Redis pub/sub (one channel per org)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from app.deps import AuthDep, RedisDep
from app.pipeline import feed_channel

router = APIRouter(prefix="/stream", tags=["live"])

MAX_STREAMS_PER_USER = 5
PING_SECONDS = 15.0


@router.get("/events")
async def stream_events(request: Request, ctx: AuthDep, redis: RedisDep) -> StreamingResponse:
    slot_key = f"hn:streams:{ctx.user_id}"
    open_streams = await redis.incr(slot_key)
    await redis.expire(slot_key, 3600)
    if open_streams > MAX_STREAMS_PER_USER:
        await redis.decr(slot_key)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many open live streams")

    channel = feed_channel(ctx.org_id)  # tenant isolation: only ever the caller's org channel

    async def gen() -> AsyncIterator[bytes]:
        pubsub = redis.pubsub()
        await pubsub.subscribe(channel)
        try:
            yield b"retry: 3000\n\n"
            loop = asyncio.get_running_loop()
            last_ping = loop.time()
            while not await request.is_disconnected():
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if msg and msg.get("type") == "message":
                    data: bytes = msg["data"]
                    # Payload is JSON (no raw newlines), so it is a single SSE data line.
                    yield b"event: event\ndata: " + data.replace(b"\n", b" ") + b"\n\n"
                elif loop.time() - last_ping > PING_SECONDS:
                    last_ping = loop.time()
                    yield b": ping\n\n"
        finally:
            await pubsub.unsubscribe(channel)
            await pubsub.aclose()  # type: ignore[no-untyped-call]
            await redis.decr(slot_key)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
