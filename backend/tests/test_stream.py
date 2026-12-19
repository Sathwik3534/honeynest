from __future__ import annotations

from sqlalchemy import event
from starlette.requests import Request


async def test_live_feed_does_not_hold_a_db_connection(alice, engine, monkeypatch):
    """A stream lives for minutes; holding its login-check connection would drain the pool."""
    in_use = 0
    during_stream: list[int] = []

    def checkout(*_):
        nonlocal in_use
        in_use += 1

    def checkin(*_):
        nonlocal in_use
        in_use -= 1

    event.listen(engine.sync_engine, "checkout", checkout)
    event.listen(engine.sync_engine, "checkin", checkin)

    async def disconnected(_: Request) -> bool:
        during_stream.append(in_use)  # runs inside the stream loop
        return True  # end the stream

    monkeypatch.setattr(Request, "is_disconnected", disconnected)
    r = await alice.client.get("/api/v1/stream/events")
    assert r.status_code == 200
    assert during_stream == [0]
