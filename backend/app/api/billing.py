"""Stripe (test mode) subscriptions: Checkout to upgrade, Billing Portal to manage, webhooks
to move ``Org.plan``. Plan limits are enforced server-side (app/plans.py); Stripe only decides
which plan an org is on.

Only test-mode keys are accepted (``sk_test_``/``rk_test_``). Webhooks are authenticated with the
``Stripe-Signature`` header (HMAC-SHA256 of ``{t}.{payload}``, 5-minute tolerance), verified over
the raw body before parsing.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import time
import uuid
from collections.abc import Callable
from typing import Any

import httpx
from fastapi import APIRouter, HTTPException, Request, status
from pydantic import BaseModel
from pydantic_core import from_json
from sqlalchemy import func, select

from app.config import get_settings
from app.deps import AuthDep, OwnerDep, SessionDep
from app.models import AuditLog, Org, Sensor
from app.plans import PLANS
from app.tenancy import audit

router = APIRouter(prefix="/billing", tags=["billing"])
log = logging.getLogger("honeynest.billing")

STRIPE_API = "https://api.stripe.com/v1"
WEBHOOK_TOLERANCE = 300
ACTIVE_STATUSES = {"active", "trialing", "past_due"}

# Test hook: tests inject an httpx.MockTransport.
_transport_factory: Callable[[], httpx.AsyncBaseTransport | None] = lambda: None  # noqa: E731


def set_transport_factory(f: Callable[[], httpx.AsyncBaseTransport | None]) -> None:
    global _transport_factory
    _transport_factory = f


def _secret() -> str:
    key = get_settings().stripe_secret_key
    if key is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Billing is not configured")
    value = key.get_secret_value()
    if not value.startswith(("sk_test_", "rk_test_")):
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE, "Only Stripe test-mode keys are supported"
        )
    return value


async def _stripe(path: str, data: dict[str, str]) -> dict[str, Any]:
    async with httpx.AsyncClient(
        timeout=10.0, transport=_transport_factory(), auth=(_secret(), "")
    ) as client:
        r = await client.post(f"{STRIPE_API}{path}", data=data)
    if r.status_code >= 400:
        log.warning("stripe %s failed: %s", path, r.status_code)
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "Payment provider error")
    body: dict[str, Any] = from_json(r.content)
    return body


class PlanOut(BaseModel):
    id: str
    name: str
    max_sensors: int
    retention_days: int
    price_usd_month: int


class BillingOut(BaseModel):
    plan: str
    plans: list[PlanOut]
    sensors_used: int
    sensor_limit: int
    stripe_enabled: bool
    has_customer: bool


class RedirectOut(BaseModel):
    url: str


@router.get("", response_model=BillingOut)
async def billing_status(ctx: AuthDep, session: SessionDep) -> BillingOut:
    used = (
        await session.execute(
            select(func.count()).select_from(Sensor).where(Sensor.org_id == ctx.org_id)
        )
    ).scalar_one()
    s = get_settings()
    plan = PLANS.get(ctx.org.plan, PLANS["free"])
    return BillingOut(
        plan=plan.id,
        plans=[PlanOut(**p.__dict__) for p in PLANS.values()],
        sensors_used=int(used),
        sensor_limit=plan.max_sensors,
        stripe_enabled=bool(s.stripe_secret_key and s.stripe_price_pro),
        has_customer=bool(ctx.org.stripe_customer_id),
    )


@router.post("/checkout", response_model=RedirectOut)
async def create_checkout(ctx: OwnerDep, session: SessionDep, request: Request) -> RedirectOut:
    s = get_settings()
    if not s.stripe_price_pro:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Billing is not configured")
    if ctx.org.plan == "pro":
        raise HTTPException(status.HTTP_409_CONFLICT, "Already on Pro")
    data = {
        "mode": "subscription",
        "line_items[0][price]": s.stripe_price_pro,
        "line_items[0][quantity]": "1",
        "client_reference_id": str(ctx.org_id),
        "metadata[org_id]": str(ctx.org_id),
        "subscription_data[metadata][org_id]": str(ctx.org_id),
        "success_url": f"{s.app_url}/settings?billing=success",
        "cancel_url": f"{s.app_url}/settings?billing=cancelled",
    }
    if ctx.org.stripe_customer_id:
        data["customer"] = ctx.org.stripe_customer_id
    else:
        data["customer_email"] = ctx.user.email
    checkout = await _stripe("/checkout/sessions", data)
    audit(
        session,
        ctx,
        "billing.checkout_started",
        target_type="org",
        target_id=ctx.org_id,
        request=request,
    )
    await session.commit()
    return RedirectOut(url=str(checkout["url"]))


@router.post("/portal", response_model=RedirectOut)
async def create_portal(ctx: OwnerDep) -> RedirectOut:
    if not ctx.org.stripe_customer_id:
        raise HTTPException(status.HTTP_409_CONFLICT, "No billing account yet")
    portal = await _stripe(
        "/billing_portal/sessions",
        {
            "customer": ctx.org.stripe_customer_id,
            "return_url": f"{get_settings().app_url}/settings",
        },
    )
    return RedirectOut(url=str(portal["url"]))


# ---------------------------------------------------------------------------------- webhook


def verify_signature(payload: bytes, header: str, secret: str, now: float | None = None) -> bool:
    parts: dict[str, list[str]] = {}
    for item in header.split(","):
        k, _, v = item.strip().partition("=")
        parts.setdefault(k, []).append(v)
    try:
        ts = int(parts.get("t", [""])[0])
    except ValueError:
        return False
    if abs((now or time.time()) - ts) > WEBHOOK_TOLERANCE:
        return False
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, sig) for sig in parts.get("v1", []))


async def _org_for(session: SessionDep, obj: dict[str, Any]) -> Org | None:
    customer = obj.get("customer")
    if isinstance(customer, str):
        org = (
            await session.execute(select(Org).where(Org.stripe_customer_id == customer))
        ).scalar_one_or_none()
        if org:
            return org
    ref = obj.get("client_reference_id") or (obj.get("metadata") or {}).get("org_id")
    try:
        return await session.get(Org, uuid.UUID(str(ref))) if ref else None
    except ValueError:
        return None


@router.post("/webhook", include_in_schema=False)
async def stripe_webhook(request: Request, session: SessionDep) -> dict[str, bool]:
    secret = get_settings().stripe_webhook_secret
    if secret is None:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Billing is not configured")
    payload = await request.body()
    if not verify_signature(
        payload, request.headers.get("stripe-signature", ""), secret.get_secret_value()
    ):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid signature")
    try:
        event = from_json(payload)
        etype: str = event["type"]
        obj: dict[str, Any] = event["data"]["object"]
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Malformed event") from None

    org = await _org_for(session, obj)
    if org is None or org.is_demo:
        return {"received": True}
    old = org.plan
    if etype == "checkout.session.completed" and obj.get("mode") == "subscription":
        if isinstance(obj.get("customer"), str):
            org.stripe_customer_id = obj["customer"]
        org.plan = "pro"
    elif etype in ("customer.subscription.created", "customer.subscription.updated"):
        org.plan = "pro" if obj.get("status") in ACTIVE_STATUSES else "free"
    elif etype == "customer.subscription.deleted":
        org.plan = "free"
    else:
        return {"received": True}
    if org.plan != old:
        session.add(
            AuditLog(
                org_id=org.id,
                actor_email="stripe",
                action="billing.plan_change",
                target_type="org",
                target_id=str(org.id),
                details={"from": old, "to": org.plan, "event": etype},
            )
        )
    await session.commit()
    return {"received": True}
