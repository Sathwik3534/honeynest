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

## D-006 Sensor credentials are derived, not stored
A sensor API key is `hnk_<key_id>_<secret>` with `secret = HMAC-SHA256(HN_SENSOR_SECRET_KEY,
key_id)`. Only `key_id` is stored. A database dump alone therefore yields no usable sensor
credential; rotating a key just swaps `key_id` (the old one stops working immediately). Trade-off:
rotating the master key invalidates every sensor at once, which we accept and document.
Sensors never send the secret: each request carries `X-HN-Key-Id`, a timestamp, a nonce and an
HMAC of the body.

## D-007 Session cookies + double-submit CSRF
Access JWT (15 min, HS256 pinned, issuer checked) and an opaque refresh token (14 days) are
httpOnly, `SameSite=Strict` cookies; the refresh cookie is scoped to `/api/v1/auth`. Refresh tokens
rotate on every use and are grouped in families: presenting an already-used token revokes the
whole family (theft detection). CSRF: a JS-readable `hn_csrf` cookie must be echoed in
`X-CSRF-Token` on every unsafe cookie-authenticated request, and a present `Origin` header must be
on the allow-list. Bearer-token API clients are exempt (browsers can't forge that header).

## D-008 Cross-tenant lookups return 404, never 403
`get_owned_or_404()` filters by `org_id` in SQL, so another tenant's object is indistinguishable
from a missing one. Membership/role is re-read on every request (not trusted from the JWT) so
removals and demotions take effect immediately.

## D-009 Email verification is "soft"
Verification mail is sent (Mailpit in dev, logged if SMTP is unset) but unverified users can still
sign in and use their own org. Verification *is* required to accept an org invite, because invites
are bound to an email address and accepting one grants access to another tenant.

## D-010 asyncpg tests use a pooled engine
On Windows, SQLAlchemy `NullPool` + asyncpg occasionally hangs while closing a connection; the
Postgres test fixture uses a small pool and disposes it per test instead.
