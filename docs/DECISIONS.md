# Architecture Decision Log

Short, dated records of decisions made while building HoneyNest. Newest at the bottom.

## D-001 Monorepo layout
`backend/` (FastAPI + worker), `sensors/` (one Python package, one image, sensor type chosen by
argv), `frontend/` (Next.js), `scripts/` (seed, simulator), `loadtest/`, `docs/`.
One sensor image keeps the deploy one-liner uniform: `docker run ... honeynest/sensor ssh`.

## D-002 Python tooling: uv + Python 3.12
uv gives a lockfile and fast installs both locally and in Docker. 3.12 is the newest version that
every native dependency (asyncpg, argon2-cffi, snap7) ships wheels for on all CI targets.

## D-003 Tests run on SQLite by default, Postgres/Timescale when available
Models use portable SQLAlchemy types (`Uuid`, `JSON().with_variant(JSONB)`), so the fast unit/API
suite runs on aiosqlite with no services. When `HN_TEST_DATABASE_URL` is set (CI does this) the
same suite also runs against TimescaleDB, so Postgres-specific behaviour (hypertable, JSONB) is
still covered. Timescale DDL lives only in Alembic migrations, guarded by dialect.

## D-004 Worker: Celery on Redis
Celery is mature, has beat for periodic jobs (sensor offline sweep, retention) and runs on Redis
which we already need. Tasks are thin wrappers around async service functions, so tests call the
service functions directly and never need a broker.

## D-005 Frontend talks to the API through a same-origin proxy
Next.js rewrites `/api/*` to the backend. Cookies are therefore first-party, `SameSite=Strict`
works, and CORS can stay locked to the app origin. In production the reverse proxy (Caddy) routes
`/api/*` straight to the API.
