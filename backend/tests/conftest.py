"""Test fixtures.

Runs against SQLite by default. Set HN_TEST_DATABASE_URL (CI does) to run the same suite against
Postgres/TimescaleDB.
"""

from __future__ import annotations

import os

os.environ["HN_ENV"] = "test"
os.environ.setdefault("HN_AUTH_RATE_PER_MINUTE", "1000")

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

import fakeredis
import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from app import db as app_db
from app import redis as app_redis
from app.config import get_settings
from app.db import Base, make_engine
from app.deps import CSRF_COOKIE
from app.main import create_app
from app.pg_extras import apply_postgres_extras

PG_URL = os.environ.get("HN_TEST_DATABASE_URL")
_pg_schema_ready = False


async def _prepare_pg(eng: AsyncEngine) -> None:
    """Build the schema once per run (incl. Timescale DDL), then TRUNCATE between tests."""
    global _pg_schema_ready
    async with eng.begin() as conn:
        if not _pg_schema_ready:
            await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
            await conn.run_sync(lambda c: apply_postgres_extras(c))
            _pg_schema_ready = True
        else:
            names = ", ".join(t.name for t in Base.metadata.sorted_tables)
            await conn.execute(text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))


@pytest.fixture
async def engine(tmp_path: Any) -> AsyncIterator[AsyncEngine]:
    if PG_URL:
        eng = make_engine(PG_URL)  # NullPool+asyncpg can hang on close under Windows
        await _prepare_pg(eng)
    else:
        eng = make_engine(f"sqlite+aiosqlite:///{tmp_path / 'test.db'}")
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    app_db.configure_engine(eng)
    yield eng
    await eng.dispose()


@pytest.fixture
async def redis() -> AsyncIterator[Any]:
    client = fakeredis.FakeAsyncRedis()
    app_redis.set_redis(client)
    yield client
    await client.flushall()
    app_redis.set_redis(None)


@pytest.fixture
def settings() -> Any:
    return get_settings()


class Client(httpx.AsyncClient):
    """Browser-like client: keeps cookies and echoes the CSRF cookie on unsafe requests."""

    async def request(self, method: str, url: Any, **kw: Any) -> httpx.Response:  # type: ignore[override]
        if method.upper() not in ("GET", "HEAD", "OPTIONS"):
            token = self.cookies.get(CSRF_COOKIE)
            if token:
                headers = dict(kw.pop("headers", None) or {})
                headers.setdefault("x-csrf-token", token)
                kw["headers"] = headers
        return await super().request(method, url, **kw)


@pytest.fixture
async def app(engine: AsyncEngine, redis: Any) -> Any:
    return create_app()


def make_client(app: Any) -> Client:
    return Client(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


@pytest.fixture
async def client(app: Any) -> AsyncIterator[Client]:
    async with make_client(app) as c:
        yield c


@dataclass
class Account:
    client: Client
    email: str
    password: str
    org_id: str
    user_id: str


_counter = 0


async def signup(app: Any, org_name: str = "Acme", email: str | None = None) -> Account:
    global _counter
    _counter += 1
    email = email or f"user{_counter}@example.com"
    password = "correct horse battery staple"
    c = make_client(app)
    r = await c.post(
        "/api/v1/auth/signup", json={"email": email, "password": password, "org_name": org_name}
    )
    assert r.status_code == 201, r.text
    body = r.json()
    return Account(c, email, password, body["org"]["id"], body["id"])


@pytest.fixture
async def alice(app: Any) -> AsyncIterator[Account]:
    acct = await signup(app, "Alice Corp")
    yield acct
    await acct.client.aclose()


@pytest.fixture
async def bob(app: Any) -> AsyncIterator[Account]:
    acct = await signup(app, "Bob Industries")
    yield acct
    await acct.client.aclose()


@pytest.fixture
def captured() -> Any:
    """Capture event ids that ingestion would hand to the worker."""
    from app import pipeline

    ids: list[list[int]] = []

    async def fake(event_ids: list[int]) -> None:
        ids.append(event_ids)

    pipeline.set_enqueuer(fake)
    yield ids
    pipeline.set_enqueuer(None)
