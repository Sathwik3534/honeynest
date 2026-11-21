from __future__ import annotations

import random

from app.db import get_sessionmaker
from scripts.seed import ensure_demo_org, synth_events


async def _seed():
    async with get_sessionmaker()() as session:
        org, _, sensors = await ensure_demo_org(session)
        rows = synth_events(random.Random(1), sensors, 1)
        await session.commit()
    return org, sensors, rows


async def test_demo_disabled_by_default(client):
    r = await client.post("/api/v1/auth/demo")
    assert r.status_code == 404


async def test_demo_session_is_read_only(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "demo_mode", True)
    org, sensors, rows = await _seed()
    assert {s for s in sensors} == {"ssh", "http", "ics"}
    assert rows and all(r["org_id"] == org.id for r in rows)
    r = await client.post("/api/v1/auth/demo")
    assert r.status_code == 200, r.text
    me = r.json()
    assert me["role"] == "viewer" and me["org"]["is_demo"] is True
    assert (await client.get("/api/v1/sensors")).status_code == 200
    for method, path, body in [
        ("POST", "/api/v1/sensors", {"name": "x", "type": "ssh"}),
        ("PUT", "/api/v1/org/alert-settings", {"email_enabled": False}),
        ("POST", "/api/v1/org/invites", {"email": "a@example.com"}),
        (
            "POST",
            "/api/v1/rules",
            {"name": "abc", "kind": "pattern", "params": {"contains": ["x"]}},
        ),
    ]:
        resp = await client.request(method, path, json=body)
        assert resp.status_code == 403, (path, resp.text)


async def test_demo_never_grants_admin(client, settings, monkeypatch):
    from sqlalchemy import update

    from app.models import Membership, Role

    monkeypatch.setattr(settings, "demo_mode", True)
    await _seed()
    async with get_sessionmaker()() as session:
        await session.execute(update(Membership).values(role=Role.admin))
        await session.commit()
    # Demo login only ever hands out a *viewer* membership; with none, there is no demo session.
    r = await client.post("/api/v1/auth/demo")
    assert r.status_code == 404
