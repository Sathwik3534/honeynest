"""Event search, CSV export, SSH session replay and dashboard statistics."""

from __future__ import annotations

import csv
import io
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy import ColumnElement, Numeric, Select, and_, cast, func, literal_column, or_, select
from sqlalchemy import Integer as SAInteger
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.deps import AuthContext, AuthDep, RedisDep, SessionDep
from app.models import Event, utcnow
from app.redis import rate_limit
from app.schemas import Page

router = APIRouter(tags=["events"])


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    ts: datetime
    sensor_id: uuid.UUID
    sensor_type: str
    event_type: str
    src_ip: str
    src_port: int | None
    dst_port: int | None
    session_id: str | None
    username: str | None
    password: str | None
    command: str | None
    http_method: str | None
    http_path: str | None
    user_agent: str | None
    data: dict[str, Any]
    country: str | None
    city: str | None
    lat: float | None
    lon: float | None
    asn: int | None
    as_org: str | None
    tags: list[Any]


class EventFilters(BaseModel):
    sensor_id: uuid.UUID | None = None
    event_type: str | None = None
    src_ip: str | None = None
    session_id: str | None = None
    country: str | None = None
    q: str | None = None
    since: datetime | None = None
    until: datetime | None = None


def filters_dep(
    sensor_id: uuid.UUID | None = None,
    event_type: Annotated[str | None, Query(max_length=48)] = None,
    src_ip: Annotated[str | None, Query(max_length=45)] = None,
    session_id: Annotated[str | None, Query(max_length=64)] = None,
    country: Annotated[str | None, Query(min_length=2, max_length=2)] = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> EventFilters:
    return EventFilters(
        sensor_id=sensor_id,
        event_type=event_type,
        src_ip=src_ip,
        session_id=session_id,
        country=country,
        q=q,
        since=since,
        until=until,
    )


FiltersDep = Annotated[EventFilters, Depends(filters_dep)]


def _escape_like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _conditions(ctx: AuthContext, f: EventFilters) -> list[ColumnElement[bool]]:
    conds: list[ColumnElement[bool]] = [Event.org_id == ctx.org_id]  # tenant scope, always first
    if f.sensor_id:
        conds.append(Event.sensor_id == f.sensor_id)
    if f.event_type:
        if f.event_type.endswith(".*"):
            conds.append(Event.event_type.like(_escape_like(f.event_type[:-1]) + "%", escape="\\"))
        else:
            conds.append(Event.event_type == f.event_type)
    if f.src_ip:
        conds.append(Event.src_ip == f.src_ip)
    if f.session_id:
        conds.append(Event.session_id == f.session_id)
    if f.country:
        conds.append(Event.country == f.country.upper())
    if f.since:
        conds.append(Event.ts >= f.since)
    if f.until:
        conds.append(Event.ts < f.until)
    if f.q:
        pat = f"%{_escape_like(f.q)}%"
        conds.append(
            or_(
                Event.username.ilike(pat, escape="\\"),
                Event.command.ilike(pat, escape="\\"),
                Event.http_path.ilike(pat, escape="\\"),
                Event.src_ip.ilike(pat, escape="\\"),
                Event.user_agent.ilike(pat, escape="\\"),
            )
        )
    return conds


@router.get("/events", response_model=Page[EventOut])
async def list_events(
    ctx: AuthDep,
    session: SessionDep,
    f: FiltersDep,
    before_id: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> Page[EventOut]:
    q = select(Event).where(and_(*_conditions(ctx, f)))
    if before_id:
        q = q.where(Event.id < before_id)
    rows = list((await session.execute(q.order_by(Event.id.desc()).limit(limit + 1))).scalars())
    nxt = str(rows[limit - 1].id) if len(rows) > limit else None
    return Page[EventOut](items=[EventOut.model_validate(r) for r in rows[:limit]], next_cursor=nxt)


CSV_COLUMNS = [
    "id",
    "ts",
    "sensor_id",
    "sensor_type",
    "event_type",
    "src_ip",
    "src_port",
    "dst_port",
    "session_id",
    "username",
    "password",
    "command",
    "http_method",
    "http_path",
    "user_agent",
    "country",
    "city",
    "asn",
    "as_org",
    "tags",
]
CSV_MAX_ROWS = 50_000


def csv_safe(value: Any) -> str:
    """Neutralise spreadsheet formula injection (=, +, -, @, tab, CR) in attacker data."""
    if value is None:
        return ""
    s = ",".join(map(str, value)) if isinstance(value, list) else str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


@router.get("/events/export.csv")
async def export_csv(
    ctx: AuthDep, session: SessionDep, f: FiltersDep, redis: RedisDep
) -> StreamingResponse:
    if not await rate_limit(redis, f"export:{ctx.user_id}", get_settings().export_rate_per_minute):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Export rate limit exceeded")
    q = (
        select(Event)
        .where(and_(*_conditions(ctx, f)))
        .order_by(Event.id.desc())
        .limit(CSV_MAX_ROWS)
    )

    async def gen() -> AsyncIterator[str]:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(CSV_COLUMNS)
        stream = await session.stream_scalars(q.execution_options(yield_per=1000))
        async for ev in stream:
            w.writerow([csv_safe(getattr(ev, c)) for c in CSV_COLUMNS])
            if buf.tell() > 64_000:
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue()

    stamp = utcnow().strftime("%Y%m%dT%H%M%S")
    return StreamingResponse(
        gen(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="honeynest-events-{stamp}.csv"'},
    )


class SessionReplay(BaseModel):
    session_id: str
    src_ip: str
    sensor_id: uuid.UUID
    started_at: datetime
    ended_at: datetime
    username: str | None
    password: str | None
    events: list[EventOut]


@router.get("/sessions/{session_id}", response_model=SessionReplay)
async def session_replay(session_id: str, ctx: AuthDep, session: SessionDep) -> SessionReplay:
    if len(session_id) > 64:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    rows = list(
        (
            await session.execute(
                select(Event)
                .where(Event.org_id == ctx.org_id, Event.session_id == session_id)
                .order_by(Event.ts, Event.id)
                .limit(5000)
            )
        ).scalars()
    )
    if not rows:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    login = next((e for e in rows if e.event_type == "ssh.login_success"), None)
    return SessionReplay(
        session_id=session_id,
        src_ip=rows[0].src_ip,
        sensor_id=rows[0].sensor_id,
        started_at=rows[0].ts,
        ended_at=rows[-1].ts,
        username=login.username if login else None,
        password=login.password if login else None,
        events=[EventOut.model_validate(e) for e in rows],
    )


# ------------------------------------------------------------------------------------ stats


class Bucket(BaseModel):
    ts: datetime
    count: int


class TopItem(BaseModel):
    value: str
    count: int


class GeoPoint(BaseModel):
    lat: float
    lon: float
    country: str | None
    count: int


class Overview(BaseModel):
    since: datetime
    bucket_seconds: int
    total_events: int
    unique_ips: int
    sessions: int
    login_attempts: int
    by_type: list[TopItem]
    by_sensor_type: list[TopItem]
    timeseries: list[Bucket]
    top_ips: list[TopItem]
    top_countries: list[TopItem]
    top_usernames: list[TopItem]
    top_passwords: list[TopItem]
    top_commands: list[TopItem]
    top_paths: list[TopItem]
    top_asns: list[TopItem]
    geo: list[GeoPoint]


def _bucket_seconds(hours: int) -> int:
    return 300 if hours <= 6 else 1800 if hours <= 24 else 3 * 3600 if hours <= 72 else 6 * 3600


def bucket_expr(session: AsyncSession, seconds: int) -> ColumnElement[Any]:
    """Unix-epoch bucket start, portable across Postgres and SQLite."""
    if session.get_bind().dialect.name == "postgresql":
        pg_epoch = func.extract("epoch", Event.ts)
        return cast(func.floor(pg_epoch / seconds) * seconds, SAInteger)
    lite_epoch = cast(func.strftime("%s", Event.ts), SAInteger)
    return (lite_epoch / seconds) * seconds


async def _top(
    session: AsyncSession,
    base: list[ColumnElement[bool]],
    col: Any,
    n: int = 10,
    extra: list[ColumnElement[bool]] | None = None,
) -> list[TopItem]:
    q: Select[Any] = (
        select(col, func.count().label("c"))
        .where(*base, col.is_not(None), *(extra or []))
        .group_by(col)
        .order_by(literal_column("c").desc())
        .limit(n)
    )
    return [TopItem(value=str(v), count=int(c)) for v, c in (await session.execute(q)).all()]


@router.get("/stats/overview", response_model=Overview)
async def overview(
    ctx: AuthDep,
    session: SessionDep,
    hours: Annotated[int, Query(ge=1, le=24 * 30)] = 24,
    sensor_id: uuid.UUID | None = None,
) -> Overview:
    since = utcnow() - timedelta(hours=hours)
    base: list[ColumnElement[bool]] = [Event.org_id == ctx.org_id, Event.ts >= since]
    if sensor_id:
        base.append(Event.sensor_id == sensor_id)

    totals = (
        await session.execute(
            select(
                func.count(),
                func.count(func.distinct(Event.src_ip)),
                func.count(func.distinct(Event.session_id)),
                func.count().filter(
                    Event.event_type.in_(
                        ["ssh.login_failed", "ssh.login_success", "http.login_attempt"]
                    )
                ),
            ).where(*base)
        )
    ).one()

    secs = _bucket_seconds(hours)
    b = bucket_expr(session, secs).label("b")
    series_rows = (
        await session.execute(select(b, func.count()).where(*base).group_by(b).order_by(b))
    ).all()
    series = [Bucket(ts=datetime.fromtimestamp(int(t), UTC), count=int(c)) for t, c in series_rows]

    lat = func.round(cast(Event.lat, Numeric), 1)
    lon = func.round(cast(Event.lon, Numeric), 1)
    geo_rows = (
        await session.execute(
            select(lat, lon, Event.country, func.count())
            .where(*base, Event.lat.is_not(None), Event.lon.is_not(None))
            .group_by(lat, lon, Event.country)
            .order_by(func.count().desc())
            .limit(500)
        )
    ).all()

    return Overview(
        since=since,
        bucket_seconds=secs,
        total_events=int(totals[0]),
        unique_ips=int(totals[1]),
        sessions=int(totals[2]),
        login_attempts=int(totals[3] or 0),
        by_type=await _top(session, base, Event.event_type, 30),
        by_sensor_type=await _top(session, base, Event.sensor_type, 5),
        timeseries=series,
        top_ips=await _top(session, base, Event.src_ip),
        top_countries=await _top(session, base, Event.country),
        top_usernames=await _top(session, base, Event.username),
        top_passwords=await _top(session, base, Event.password),
        top_commands=await _top(
            session, base, Event.command, extra=[Event.event_type == "ssh.command"]
        ),
        top_paths=await _top(session, base, Event.http_path),
        top_asns=await _top(session, base, Event.as_org),
        geo=[
            GeoPoint(lat=float(la), lon=float(lo), country=c, count=int(n))
            for la, lo, c, n in geo_rows
        ],
    )
