"""Strict tenant isolation: org B must never see or modify org A's resources."""

from __future__ import annotations

import uuid


async def _make_sensor(acct, name="edge-1", type_="ssh"):
    r = await acct.client.post("/api/v1/sensors", json={"name": name, "type": type_})
    assert r.status_code == 201, r.text
    return r.json()


async def test_sensor_list_is_scoped(alice, bob):
    await _make_sensor(alice, "alice-ssh")
    await _make_sensor(bob, "bob-http", "http")
    a = (await alice.client.get("/api/v1/sensors")).json()
    b = (await bob.client.get("/api/v1/sensors")).json()
    assert [s["name"] for s in a] == ["alice-ssh"]
    assert [s["name"] for s in b] == ["bob-http"]


async def test_cross_tenant_access_is_404(alice, bob):
    sid = (await _make_sensor(alice))["sensor"]["id"]
    c = bob.client
    assert (await c.get(f"/api/v1/sensors/{sid}")).status_code == 404
    assert (await c.patch(f"/api/v1/sensors/{sid}", json={"name": "pwned"})).status_code == 404
    assert (await c.post(f"/api/v1/sensors/{sid}/rotate-key")).status_code == 404
    assert (await c.delete(f"/api/v1/sensors/{sid}")).status_code == 404
    # Same status as a nonexistent id: no cross-tenant existence oracle.
    assert (await c.get(f"/api/v1/sensors/{uuid.uuid4()}")).status_code == 404
    # Alice's sensor untouched
    s = (await alice.client.get(f"/api/v1/sensors/{sid}")).json()
    assert s["name"] == "edge-1"


async def test_same_sensor_name_allowed_across_tenants(alice, bob):
    await _make_sensor(alice, "edge")
    await _make_sensor(bob, "edge")


async def test_audit_log_scoped(alice, bob):
    await _make_sensor(alice)
    a = (await alice.client.get("/api/v1/org/audit")).json()["items"]
    b = (await bob.client.get("/api/v1/org/audit")).json()["items"]
    assert any(e["action"] == "sensor.create" for e in a)
    assert b == []


async def test_members_scoped(alice, bob):
    a = (await alice.client.get("/api/v1/org/members")).json()
    assert [m["email"] for m in a] == [alice.email]
    r = await bob.client.patch(f"/api/v1/org/members/{alice.user_id}", json={"role": "viewer"})
    assert r.status_code == 404
    r = await bob.client.delete(f"/api/v1/org/members/{alice.user_id}")
    assert r.status_code == 404


async def test_cannot_switch_into_foreign_org(alice, bob):
    r = await bob.client.post("/api/v1/auth/switch-org", json={"org_id": alice.org_id})
    assert r.status_code == 404


async def test_token_for_removed_member_stops_working(app, alice):
    """Membership is checked per request, not baked into the JWT."""
    import re

    from app import mailer
    from tests.conftest import signup

    mailer.OUTBOX.clear()
    carol = await signup(app, "Carol Org", email="carol@example.com")
    verify = re.search(r"token=([\w-]+)", mailer.OUTBOX[-1].get_content()).group(1)
    await carol.client.post("/api/v1/auth/verify-email", json={"token": verify})

    inv = (
        await alice.client.post(
            "/api/v1/org/invites", json={"email": "carol@example.com", "role": "admin"}
        )
    ).json()
    token = inv["accept_url"].split("token=")[1]
    assert (
        await carol.client.post("/api/v1/invites/accept", json={"token": token})
    ).status_code == 200
    sw = await carol.client.post("/api/v1/auth/switch-org", json={"org_id": alice.org_id})
    assert sw.status_code == 200
    assert (await carol.client.get("/api/v1/sensors")).status_code == 200

    r = await alice.client.delete(f"/api/v1/org/members/{carol.user_id}")
    assert r.status_code == 204
    assert (await carol.client.get("/api/v1/sensors")).status_code == 401
    await carol.client.aclose()
