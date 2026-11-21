from __future__ import annotations

import hashlib
import hmac
import json
import time
from urllib.parse import parse_qs

import httpx
import pytest
from pydantic import SecretStr

from app.api import billing

WHSEC = "whsec_test_123"


def _sign(payload: bytes, ts: int | None = None, secret: str = WHSEC) -> str:
    ts = ts or int(time.time())
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return f"t={ts},v1={sig}"


@pytest.fixture
def stripe(settings, monkeypatch):
    monkeypatch.setattr(settings, "stripe_secret_key", SecretStr("sk_test_abc"))
    monkeypatch.setattr(settings, "stripe_webhook_secret", SecretStr(WHSEC))
    monkeypatch.setattr(settings, "stripe_price_pro", "price_test_pro")
    calls: list[tuple[str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "api.stripe.com"
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        calls.append((request.url.path, form))
        if request.url.path.endswith("/checkout/sessions"):
            return httpx.Response(
                200, json={"id": "cs_test_1", "url": "https://checkout.stripe.com/c/pay/cs_test_1"}
            )
        return httpx.Response(200, json={"url": "https://billing.stripe.com/p/session/x"})

    billing.set_transport_factory(lambda: httpx.MockTransport(handler))
    yield calls
    billing.set_transport_factory(lambda: None)


async def _webhook(client, event: dict, sig: str | None = None):
    body = json.dumps(event).encode()
    return await client.post(
        "/api/v1/billing/webhook",
        content=body,
        headers={"stripe-signature": sig or _sign(body), "content-type": "application/json"},
    )


def test_signature_verification():
    body = b'{"a":1}'
    assert billing.verify_signature(body, _sign(body), WHSEC)
    assert not billing.verify_signature(body, _sign(body, secret="whsec_other"), WHSEC)
    assert not billing.verify_signature(b'{"a":2}', _sign(body), WHSEC)
    assert not billing.verify_signature(body, _sign(body, ts=int(time.time()) - 3600), WHSEC)
    assert not billing.verify_signature(body, "garbage", WHSEC)


async def test_status_and_disabled_without_keys(alice):
    r = (await alice.client.get("/api/v1/billing")).json()
    assert r["plan"] == "free" and r["sensor_limit"] == 3 and r["stripe_enabled"] is False
    assert (await alice.client.post("/api/v1/billing/checkout")).status_code == 503


async def test_live_keys_refused(alice, settings, monkeypatch):
    monkeypatch.setattr(settings, "stripe_secret_key", SecretStr("sk_live_nope"))
    monkeypatch.setattr(settings, "stripe_price_pro", "price_x")
    assert (await alice.client.post("/api/v1/billing/checkout")).status_code == 503


async def test_checkout_then_webhook_upgrades_and_downgrades(client, alice, stripe):
    r = await alice.client.post("/api/v1/billing/checkout")
    assert r.status_code == 200 and r.json()["url"].startswith("https://checkout.stripe.com/")
    path, form = stripe[0]
    assert path == "/v1/checkout/sessions"
    assert form["client_reference_id"] == alice.org_id and form["mode"] == "subscription"
    assert form["line_items[0][price]"] == "price_test_pro"

    done = {
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "mode": "subscription",
                "customer": "cus_test_1",
                "client_reference_id": alice.org_id,
            }
        },
    }
    assert (await _webhook(client, done)).status_code == 200
    status_ = (await alice.client.get("/api/v1/billing")).json()
    assert status_["plan"] == "pro" and status_["sensor_limit"] == 25 and status_["has_customer"]
    for i in range(4):  # beyond the free limit now
        assert (
            await alice.client.post("/api/v1/sensors", json={"name": f"s{i}", "type": "ssh"})
        ).status_code == 201

    r = await alice.client.post("/api/v1/billing/portal")
    assert r.status_code == 200 and stripe[-1][1]["customer"] == "cus_test_1"

    gone = {"type": "customer.subscription.deleted", "data": {"object": {"customer": "cus_test_1"}}}
    assert (await _webhook(client, gone)).status_code == 200
    assert (await alice.client.get("/api/v1/billing")).json()["plan"] == "free"
    assert (
        await alice.client.post("/api/v1/sensors", json={"name": "s9", "type": "ssh"})
    ).status_code == 402
    actions = [a["action"] for a in (await alice.client.get("/api/v1/org/audit")).json()["items"]]
    assert "billing.plan_change" in actions


async def test_forged_webhook_rejected(client, alice, stripe):
    evil = {
        "type": "checkout.session.completed",
        "data": {
            "object": {
                "mode": "subscription",
                "customer": "cus_x",
                "client_reference_id": alice.org_id,
            }
        },
    }
    r = await _webhook(client, evil, sig=_sign(b"{}"))
    assert r.status_code == 400
    r = await _webhook(client, evil, sig=_sign(json.dumps(evil).encode(), secret="whsec_guess"))
    assert r.status_code == 400
    assert (await alice.client.get("/api/v1/billing")).json()["plan"] == "free"


async def test_billing_owner_only(app, alice, stripe):
    import re

    from app import mailer
    from tests.conftest import signup

    mailer.OUTBOX.clear()
    admin = await signup(app, "Other", email="billing-admin@example.com")
    token = re.search(r"token=([\w-]+)", mailer.OUTBOX[-1].get_content()).group(1)
    await admin.client.post("/api/v1/auth/verify-email", json={"token": token})
    inv = (
        await alice.client.post(
            "/api/v1/org/invites", json={"email": "billing-admin@example.com", "role": "admin"}
        )
    ).json()
    await admin.client.post(
        "/api/v1/invites/accept", json={"token": inv["accept_url"].split("token=")[1]}
    )
    await admin.client.post("/api/v1/auth/switch-org", json={"org_id": alice.org_id})
    assert (await admin.client.post("/api/v1/billing/checkout")).status_code == 403
    await admin.client.aclose()
