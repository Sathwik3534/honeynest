"""Plan definitions (enforced server-side; billing only changes ``Org.plan``)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    id: str
    name: str
    max_sensors: int
    retention_days: int
    price_usd_month: int


PLANS: dict[str, Plan] = {
    "free": Plan("free", "Free", max_sensors=3, retention_days=7, price_usd_month=0),
    "pro": Plan("pro", "Pro", max_sensors=25, retention_days=90, price_usd_month=29),
}


def sensor_limit(plan: str) -> int:
    return PLANS.get(plan, PLANS["free"]).max_sensors
