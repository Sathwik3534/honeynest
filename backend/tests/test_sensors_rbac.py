from __future__ import annotations

import re
import shlex

import yaml

from app import mailer
from tests.conftest import signup


async def test_create_sensor_returns_credentials_once(alice):
    r = await alice.client.post("/api/v1/sensors", json={"name": "edge-1", "type": "ssh"})
    assert r.status_code == 201
    body = r.json()
    key = body["api_key"]
    assert key.startswith("hnk_") and body["sensor"]["key_id"] in key
    cmd = shlex.split(body["docker_command"])
    for flag in ("--read-only", "--cap-drop", "--security-opt", "--pids-limit", "--memory"):
        assert flag in cmd
    assert "10001:10001" in cmd
    assert "-p" in cmd and "22:2222" in cmd
    assert body["sensor"]["status"] == "never_seen"
    compose = yaml.safe_load(body["compose_snippet"])
    net = compose["networks"]["honeypot"]
    assert net["ipam"]["config"][0]["subnet"] == "172.31.250.0/24"
    (svc,) = compose["services"].values()
    assert svc["networks"] == ["honeypot"] and svc["read_only"] is True
    assert svc["cap_drop"] == ["ALL"] and svc["user"] == "10001:10001"
    # The key is not retrievable afterwards.
    listed = (await alice.client.get("/api/v1/sensors")).json()
    assert key not in str(listed)


async def test_rotate_key_changes_key(alice):
    s = (await alice.client.post("/api/v1/sensors", json={"name": "e", "type": "http"})).json()
    r = (await alice.client.post(f"/api/v1/sensors/{s['sensor']['id']}/rotate-key")).json()
    assert r["api_key"] != s["api_key"]
    assert r["sensor"]["key_id"] != s["sensor"]["key_id"]
    audit = (await alice.client.get("/api/v1/org/audit")).json()["items"]
    assert audit[0]["action"] == "sensor.rotate_key"


async def test_sensor_name_validation(alice):
    for bad in ["", "a" * 65, "x; rm -rf /", "$(id)", "<img src=x>"]:
        r = await alice.client.post("/api/v1/sensors", json={"name": bad, "type": "ssh"})
        assert r.status_code == 422, bad
    r = await alice.client.post("/api/v1/sensors", json={"name": "ok", "type": "telnet"})
    assert r.status_code == 422


async def test_plan_limit(alice):
    for i in range(3):
        assert (
            await alice.client.post("/api/v1/sensors", json={"name": f"s{i}", "type": "ssh"})
        ).status_code == 201
    r = await alice.client.post("/api/v1/sensors", json={"name": "s4", "type": "ssh"})
    assert r.status_code == 402


async def _join(app, owner, role, email):
    mailer.OUTBOX.clear()
    acct = await signup(app, "Own Org", email=email)
    token = re.search(r"token=([\w-]+)", mailer.OUTBOX[-1].get_content()).group(1)
    await acct.client.post("/api/v1/auth/verify-email", json={"token": token})
    inv = await owner.client.post("/api/v1/org/invites", json={"email": email, "role": role})
    assert inv.status_code == 201, inv.text
    itoken = inv.json()["accept_url"].split("token=")[1]
    assert (
        await acct.client.post("/api/v1/invites/accept", json={"token": itoken})
    ).status_code == 200
    assert (
        await acct.client.post("/api/v1/auth/switch-org", json={"org_id": owner.org_id})
    ).status_code == 200
    return acct


async def test_viewer_is_read_only(app, alice):
    viewer = await _join(app, alice, "viewer", "viewer@example.com")
    assert (await viewer.client.get("/api/v1/sensors")).status_code == 200
    r = await viewer.client.post("/api/v1/sensors", json={"name": "x", "type": "ssh"})
    assert r.status_code == 403
    assert (await viewer.client.get("/api/v1/org/audit")).status_code == 403
    r = await viewer.client.post("/api/v1/org/invites", json={"email": "z@example.com"})
    assert r.status_code == 403
    await viewer.client.aclose()


async def test_admin_cannot_escalate(app, alice):
    admin = await _join(app, alice, "admin", "admin@example.com")
    assert (
        await admin.client.post("/api/v1/sensors", json={"name": "a", "type": "ssh"})
    ).status_code == 201
    r = await admin.client.post(
        "/api/v1/org/invites", json={"email": "o@example.com", "role": "owner"}
    )
    assert r.status_code == 403
    r = await admin.client.patch(f"/api/v1/org/members/{admin.user_id}", json={"role": "owner"})
    assert r.status_code == 403
    await admin.client.aclose()


async def test_last_owner_cannot_be_removed(alice):
    r = await alice.client.delete(f"/api/v1/org/members/{alice.user_id}")
    assert r.status_code == 409
    r = await alice.client.patch(f"/api/v1/org/members/{alice.user_id}", json={"role": "viewer"})
    assert r.status_code == 409


async def test_invite_requires_matching_verified_email(app, alice, bob):
    inv = (
        await alice.client.post("/api/v1/org/invites", json={"email": "someone@example.com"})
    ).json()
    token = inv["accept_url"].split("token=")[1]
    r = await bob.client.post("/api/v1/invites/accept", json={"token": token})
    assert r.status_code == 403
