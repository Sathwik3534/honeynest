"""IP enrichment: GeoIP city + ASN (MaxMind GeoLite2 or any MaxMind-format DB, e.g. DB-IP Lite),
optional AbuseIPDB reputation. Every source is optional; missing DBs degrade to "no geo"."""

from __future__ import annotations

import ipaddress
import logging
import os
import uuid
from dataclasses import dataclass
from datetime import timedelta
from functools import lru_cache
from typing import Any

import httpx
from pydantic_core import from_json
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.models import Attacker, Event, utcnow

log = logging.getLogger("honeynest.enrichment")


@dataclass(frozen=True)
class GeoInfo:
    country: str | None = None
    city: str | None = None
    lat: float | None = None
    lon: float | None = None
    asn: int | None = None
    as_org: str | None = None


EMPTY = GeoInfo()


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


class GeoIP:
    def __init__(self, city_path: str, asn_path: str) -> None:
        self.city: Any = None
        self.asn: Any = None
        try:
            import geoip2.database

            if os.path.exists(city_path):
                self.city = geoip2.database.Reader(city_path)
            if os.path.exists(asn_path):
                self.asn = geoip2.database.Reader(asn_path)
        except Exception as exc:  # corrupt DB etc. -> degrade, never crash the worker
            log.warning("GeoIP unavailable: %s", exc)
        if not self.city:
            log.info("GeoIP city DB not found at %s; geo enrichment disabled", city_path)

    @lru_cache(maxsize=50_000)  # noqa: B019 - process-lifetime singleton, bounded cache
    def lookup(self, ip: str) -> GeoInfo:
        if not is_public(ip):
            return EMPTY
        country = city = as_org = None
        lat = lon = None
        asn = None
        if self.city:
            try:
                r = self.city.city(ip)
                country = r.country.iso_code
                city = (r.city.name or None) and r.city.name[:128]
                lat, lon = r.location.latitude, r.location.longitude
            except Exception:  # noqa: S110  # nosec B110 - address not in DB
                pass
        if self.asn:
            try:
                a = self.asn.asn(ip)
                asn = a.autonomous_system_number
                as_org = (a.autonomous_system_organization or "")[:256] or None
            except Exception:  # noqa: S110  # nosec B110 - address not in DB
                pass
        return GeoInfo(country, city, lat, lon, asn, as_org)


@lru_cache(maxsize=1)
def get_geoip() -> GeoIP:
    s = get_settings()
    return GeoIP(s.geoip_city_db, s.geoip_asn_db)


# ------------------------------------------------------------------------------- AbuseIPDB

ABUSE_CACHE_TTL = 24 * 3600
ABUSE_MAX_LOOKUPS_PER_BATCH = 5


async def abuse_score(redis: Redis, ip: str, client: httpx.AsyncClient | None = None) -> int | None:
    """Confidence score 0-100, cached in Redis for 24h. None when disabled or unavailable."""
    key = get_settings().abuseipdb_api_key
    if key is None or not is_public(ip):
        return None
    cached = await redis.get(f"abuse:{ip}")
    if cached is not None:
        return int(cached)
    own = client is None
    client = client or httpx.AsyncClient(timeout=3.0)
    try:
        r = await client.get(
            "https://api.abuseipdb.com/api/v2/check",  # fixed host: no SSRF surface
            params={"ipAddress": ip, "maxAgeInDays": "90"},
            headers={"Key": key.get_secret_value(), "Accept": "application/json"},
        )
        if r.status_code != 200:
            return None
        score = int(from_json(r.content)["data"]["abuseConfidenceScore"])
        await redis.set(f"abuse:{ip}", str(score), ex=ABUSE_CACHE_TTL)
        return score
    except (httpx.HTTPError, KeyError, ValueError, TypeError):
        return None
    finally:
        if own:
            await client.aclose()


# --------------------------------------------------------------------------- pipeline hook


async def enrich_events(session: AsyncSession, redis: Redis, events: list[Event]) -> None:
    geo = get_geoip()
    for e in events:
        if e.enriched:
            continue
        g = geo.lookup(e.src_ip)
        e.country, e.city, e.lat, e.lon, e.asn, e.as_org = (
            g.country,
            g.city,
            g.lat,
            g.lon,
            g.asn,
            g.as_org,
        )
        e.enriched = True
    await upsert_attackers(session, redis, events)


async def upsert_attackers(session: AsyncSession, redis: Redis, events: list[Event]) -> None:
    by_key: dict[tuple[Any, str], list[Event]] = {}
    for e in events:
        by_key.setdefault((e.org_id, e.src_ip), []).append(e)
    if not by_key:
        return
    # Insert-if-missing first (race-safe across workers), then lock and update the rows.
    now = utcnow()
    rows = [
        {
            "id": uuid.uuid4(),
            "org_id": org_id,
            "ip": ip,
            "first_seen": now,
            "last_seen": now,
            "event_count": 0,
            "classifications": [],
        }
        for (org_id, ip) in by_key
    ]
    dialect = session.get_bind().dialect.name
    ins = pg_insert if dialect == "postgresql" else sqlite_insert
    await session.execute(
        ins(Attacker).values(rows).on_conflict_do_nothing(index_elements=["org_id", "ip"])
    )
    existing = {
        (a.org_id, a.ip): a
        for a in (
            await session.execute(
                select(Attacker)
                .where(
                    Attacker.org_id.in_({k[0] for k in by_key}),
                    Attacker.ip.in_({k[1] for k in by_key}),
                )
                .with_for_update()
            )
        ).scalars()
    }
    lookups = 0
    stale = utcnow() - timedelta(seconds=ABUSE_CACHE_TTL)
    for (org_id, ip), evs in by_key.items():
        a = existing[(org_id, ip)]
        first = min(e.ts for e in evs)
        last = max(e.ts for e in evs)
        a.last_seen = last if a.event_count == 0 else max(a.last_seen, last)
        a.first_seen = first if a.event_count == 0 else min(a.first_seen, first)
        a.event_count = (a.event_count or 0) + len(evs)
        a.country, a.asn, a.as_org = evs[0].country, evs[0].asn, evs[0].as_org
        if (
            (a.abuse_checked_at is None or a.abuse_checked_at < stale)
            and lookups < ABUSE_MAX_LOOKUPS_PER_BATCH
            and get_settings().abuseipdb_api_key
        ):
            lookups += 1
            a.abuse_score = await abuse_score(redis, ip)
            a.abuse_checked_at = utcnow()
    await session.flush()
