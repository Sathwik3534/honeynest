import asyncio
import hashlib
import hmac
import json

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from honeynest_sensor.config import ConfigError, SensorConfig, parse_sensor_key
from honeynest_sensor.reporter import Reporter, make_event, sign, signed_headers
from tests.conftest import KEY_ID, SECRET


def test_parse_sensor_key():
    key_id, secret = parse_sensor_key(f"hnk_{KEY_ID}_{SECRET.decode()}")
    assert key_id == KEY_ID and secret == SECRET
    for bad in ["", "hnk_short_x", f"hnk_{KEY_ID}_{'z' * 64}", f"xx_{KEY_ID}_{SECRET.decode()}"]:
        with pytest.raises(ConfigError):
            parse_sensor_key(bad)


def test_signature_matches_server_algorithm():
    """Must stay byte-for-byte compatible with backend app.security.sign_payload."""
    body = b'{"events":[]}'
    expected = hmac.new(SECRET, b"1700000000.nonce-123." + body, hashlib.sha256).hexdigest()
    assert sign(SECRET, "1700000000", "nonce-123", body) == expected
    h = signed_headers(KEY_ID, SECRET, body)
    assert h["x-hn-key-id"] == KEY_ID
    assert h["x-hn-signature"] == sign(SECRET, h["x-hn-timestamp"], h["x-hn-nonce"], body)


def test_make_event_caps_and_escapes():
    e = make_event("ssh.command", "1.2.3.4", command="x\x00" * 5000, username=None)
    assert "username" not in e
    assert len(e["command"]) == 4096 and "\x00" not in e["command"]


async def _fake_api(handler):
    app = web.Application()
    app.router.add_post("/api/v1/ingest/events", handler)
    app.router.add_post("/api/v1/ingest/heartbeat", lambda r: web.json_response({}, status=202))
    server = TestServer(app)
    await server.start_server()
    return server


async def test_reporter_batches_and_signs(config):
    received: list[dict] = []

    async def handler(request: web.Request):
        body = await request.read()
        h = request.headers
        assert h["x-hn-signature"] == sign(SECRET, h["x-hn-timestamp"], h["x-hn-nonce"], body)
        received.append(json.loads(body))
        return web.json_response({"accepted": 1}, status=202)

    server = await _fake_api(handler)
    cfg = SensorConfig(
        **{**config.__dict__, "api_url": str(server.make_url("")).rstrip("/"), "batch_size": 3}
    )
    rep = Reporter(cfg)
    await rep.start()
    for i in range(7):
        rep.emit(make_event("conn.open", "10.0.0.1", src_port=i))
    await asyncio.sleep(0.4)
    await rep.stop()
    await server.close()
    sizes = [len(b["events"]) for b in received]
    assert sum(sizes) == 7 and max(sizes) <= 3
    assert rep.sent == 7


async def test_reporter_retries_then_succeeds(config):
    calls = {"n": 0}

    async def flaky(request: web.Request):
        calls["n"] += 1
        await request.read()
        if calls["n"] == 1:
            return web.json_response({}, status=503)
        return web.json_response({"accepted": 1}, status=202)

    server = await _fake_api(flaky)
    cfg = SensorConfig(**{**config.__dict__, "api_url": str(server.make_url("")).rstrip("/")})
    rep = Reporter(cfg)
    await rep.start()
    rep.emit(make_event("conn.open", "10.0.0.1"))
    await rep.flush()
    await rep.stop()
    await server.close()
    assert calls["n"] >= 2 and rep.sent == 1


def test_queue_is_bounded(config):
    cfg = SensorConfig(**{**config.__dict__, "max_queue": 5, "batch_size": 1000})
    rep = Reporter(cfg)
    for i in range(8):
        rep.emit(make_event("conn.open", "10.0.0.1", src_port=i))
    assert rep.dropped == 3
