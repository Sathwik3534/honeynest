"""Batches events and ships them to the HoneyNest API with HMAC-signed requests."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import random
import secrets
import time
from collections import deque
from datetime import UTC, datetime
from typing import Any

import aiohttp

from honeynest_sensor import __version__
from honeynest_sensor.config import SensorConfig

log = logging.getLogger("honeynest.reporter")

# Sensor-side caps mirror the server's, so the server never has to truncate in practice.
FIELD_CAPS = {  # nosec B105 - field length caps, not secrets
    "username": 128,
    "password": 128,
    "command": 4096,
    "http_method": 16,
    "http_path": 1024,
    "user_agent": 512,
}


def sign(secret: bytes, timestamp: str, nonce: str, body: bytes) -> str:
    msg = timestamp.encode() + b"." + nonce.encode() + b"." + body
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


def signed_headers(key_id: str, secret: bytes, body: bytes) -> dict[str, str]:
    ts = str(int(time.time()))
    nonce = secrets.token_urlsafe(18)
    return {
        "content-type": "application/json",
        "x-hn-key-id": key_id,
        "x-hn-timestamp": ts,
        "x-hn-nonce": nonce,
        "x-hn-signature": sign(secret, ts, nonce, body),
        "user-agent": f"honeynest-sensor/{__version__}",
    }


def make_event(event_type: str, src_ip: str, **fields: Any) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "ts": datetime.now(UTC).isoformat(),
        "event_type": event_type,
        "src_ip": src_ip,
    }
    for k, v in fields.items():
        if v is None:
            continue
        if k in FIELD_CAPS and isinstance(v, str):
            v = v.replace("\x00", "\\x00")[: FIELD_CAPS[k]]
        ev[k] = v
    return ev


class Reporter:
    def __init__(self, config: SensorConfig, session: aiohttp.ClientSession | None = None):
        self.config = config
        self._queue: deque[dict[str, Any]] = deque(maxlen=config.max_queue)
        self._wake = asyncio.Event()
        self._session = session
        self._own_session = session is None
        self._tasks: list[asyncio.Task[None]] = []
        self.dropped = 0
        self.sent = 0

    # -------------------------------------------------------------------- producer side
    def emit(self, event: dict[str, Any]) -> None:
        if len(self._queue) == self._queue.maxlen:
            self.dropped += 1  # deque drops the oldest; we just count it
        self._queue.append(event)
        if len(self._queue) >= self.config.batch_size:
            self._wake.set()

    # -------------------------------------------------------------------- lifecycle
    async def start(self) -> None:
        if self._session is None:
            self._session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15))
        self._tasks = [
            asyncio.create_task(self._flush_loop(), name="reporter-flush"),
            asyncio.create_task(self._heartbeat_loop(), name="reporter-heartbeat"),
        ]

    async def stop(self) -> None:
        for t in self._tasks:
            t.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await self.flush()
        if self._own_session and self._session:
            await self._session.close()

    # -------------------------------------------------------------------- consumer side
    async def _flush_loop(self) -> None:
        while True:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), timeout=self.config.flush_seconds)
            self._wake.clear()
            await self.flush()

    async def flush(self) -> None:
        while self._queue:
            batch = [
                self._queue.popleft() for _ in range(min(self.config.batch_size, len(self._queue)))
            ]
            if not await self._post_with_retry(
                "/api/v1/ingest/events", {"sensor_version": __version__, "events": batch}
            ):
                # Put the batch back (oldest first) and try again on the next tick.
                self._queue.extendleft(reversed(batch))
                return

    async def _heartbeat_loop(self) -> None:
        while True:
            await self._post_with_retry(
                "/api/v1/ingest/heartbeat", {"sensor_version": __version__}, attempts=1
            )
            await asyncio.sleep(self.config.heartbeat_seconds)

    async def _post_with_retry(self, path: str, payload: dict[str, Any], attempts: int = 4) -> bool:
        if self._session is None:
            raise RuntimeError("Reporter.start() was not called")
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
        delay = 1.0
        for attempt in range(attempts):
            # Fresh timestamp + nonce per attempt (the API rejects replayed nonces).
            headers = signed_headers(self.config.key_id, self.config.secret, body)
            try:
                async with self._session.post(
                    self.config.api_url + path, data=body, headers=headers
                ) as resp:
                    if resp.status < 300:
                        if path.endswith("/events"):
                            self.sent += len(payload.get("events", []))
                        return True
                    text = (await resp.text())[:200]
                    if resp.status in (400, 401, 413, 422):
                        # Not retryable. Drop rather than wedge the queue on a poison batch.
                        log.error("API rejected %s: %s %s", path, resp.status, text)
                        return True
                    log.warning("API %s returned %s: %s", path, resp.status, text)
            except (aiohttp.ClientError, TimeoutError) as exc:
                log.warning("API %s unreachable (attempt %d): %s", path, attempt + 1, exc)
            await asyncio.sleep(delay + random.random())  # noqa: S311 - jitter, not crypto
            delay = min(delay * 2, 30)
        return False
