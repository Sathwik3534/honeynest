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

## D-011 Ingestion verifies before it parses
The HMAC is checked over the raw body before JSON parsing or any DB query (the secret is derived
from the key id, so forged requests cost one HMAC). Then: unknown/rotated key -> 401, nonce reuse
-> 409 (Redis `SET NX`, TTL = 2x clock skew), timestamp outside ±5 min -> 401, rate limit by event
count per sensor -> 429. Batches are capped at 500 events / 1 MB and inserted with one multi-row
`INSERT ... RETURNING id`.

## D-012 Attacker text is normalised, structure is validated
Free-text fields (username, password, command, path, user agent, `data`) are truncated and have
NUL bytes escaped instead of being rejected, so hostile input can't make a sensor lose a batch.
Structural fields (event type allow-list, IP, ports, session id charset) are strictly validated
and reject the batch. Event timestamps from sensors are accepted only within [now-24h, now+skew].

## D-013 Live feed = worker -> Redis pub/sub -> SSE
Ingestion commits and enqueues ids; the worker enriches, runs detection, then publishes to
`hn:feed:<org_id>`. The SSE endpoint only ever subscribes to the caller's org channel. SSE was
chosen over WebSockets: one-way, plain HTTP (works through the Next.js proxy and Caddy), automatic
reconnect, and cookie auth/CSRF semantics we already have.

## D-014 Timescale layout
`events` is a hypertable on `ts` (1-day chunks), PK `(id, ts)`, compressed after 3 days segmented
by `org_id`, hard retention 90 days. Per-plan retention (7d free / 90d pro) is enforced hourly by
the worker. Stats queries bucket by epoch arithmetic so the same SQL runs on SQLite in tests.

## D-015 Sensors are low-interaction by construction
The SSH sensor is asyncssh with a scripted fake shell (`FakeShell`): no subprocess, no real
filesystem, no outbound connections (`wget`/`curl` print DNS failures), TCP/X11/agent forwarding
and SCP refused, 10 min session cap, 200 commands, 6 auth attempts. A fixed list of weak
credentials (root/123456, admin/admin, ...) is accepted so bots proceed to post-auth behaviour.
The HTTP sensor serves fake login panels and a per-boot canary `.env`. Everything an attacker
sends is recorded, capped and shipped; nothing is executed.

## D-016 Sensor runtime sandbox
Image runs as uid 10001 on a read-only rootfs with a 16 MB noexec tmpfs, all capabilities dropped,
`no-new-privileges`, 128 pids, 256 MB RAM, 0.5 CPU. Services listen on unprivileged ports
(2222/8080/10102/5020) and Docker maps 22/80/102/502, so no `NET_BIND_SERVICE` is needed. Host keys
are generated in memory per boot unless `HN_SSH_HOST_KEY` is provided.

## D-017 X-Forwarded-For only when explicitly trusted
The HTTP sensor records the TCP peer by default. `HN_TRUST_XFF=true` (for sensors behind a CDN, and
the local demo so the simulator can spread traffic geographically) uses the left-most valid XFF.

## D-018 Dashboard XSS defence in depth
1. All attacker strings render through `<Untrusted>` as React text nodes; it also makes control,
   zero-width and bidi characters visible and caps length. 2. ESLint bans `dangerouslySetInnerHTML`,
   `innerHTML`/`outerHTML` and `insertAdjacentHTML`. 3. A per-request nonce CSP with
   `'strict-dynamic'` (set in `src/proxy.ts`) means even an escaping bug can't run injected script.
   4. Live-feed messages are shape-checked before use. 5. CSV export neutralises formula injection.
   A Playwright test ingests XSS payloads and asserts nothing executes.
   Trade-off: `style-src 'unsafe-inline'` because charts/maps set inline style attributes.

## D-019 Pages are dynamically rendered; Cache Components disabled
Nonces require per-request rendering, and every page is behind auth, so the root layout calls
`connection()` and `cacheComponents` is off. Data is fetched client-side with SWR through the
same-origin `/api` rewrite.

## D-020 Map without a tile server
Leaflet draws bundled Natural Earth country outlines (world-atlas 110m) instead of fetching
third-party tiles: no viewer IP/viewport leaks to a map CDN, works offline, and the CSP keeps
`img-src`/`connect-src` at `'self'`. Antimeridian-crossing rings are unwrapped client-side.

## D-021 SSE stream slots are expiring leases
The per-user cap (5 concurrent streams) is a Redis sorted set of connection leases refreshed by the
stream's ping loop. A plain counter leaked when a proxy dropped the client without the server
noticing; leases expire on their own. Streams also end after 10 minutes and EventSource
reconnects, bounding any orphaned upstream connection.

## D-022 Detection rules: vetted regex for built-ins, substrings for custom
Built-in signatures (malware download, exploit payloads, persistence, miners, scanners) are
reviewed regexes without nested quantifiers, run on inputs already capped at 4 KB (a test asserts
linear time on hostile input). Tenants can tune thresholds/severity or disable built-ins, and add
custom rules that match case-insensitive *substrings* only, so no tenant can submit a
catastrophic-backtracking regex to the shared worker.

## D-023 Alert dedup, ordering and delivery
Alerts are keyed `rule:src_ip`; hits within the rule window fold into the open alert (count++,
event ids appended) instead of creating new rows. Alerts are published/enqueued only after the
pipeline transaction commits. Delivery is a separate Celery task: severity floor per org, email
(SMTP) and Telegram (fixed host, no `parse_mode`, so attacker text can't inject formatting),
capped at 30 notifications/org/hour to survive alert storms, never sent twice.

## D-024 Enrichment degrades gracefully
GeoIP/ASN use any MaxMind-format DB (GeoLite2 or DB-IP Lite) if present under `data/geoip`;
otherwise events are marked enriched with no geo. AbuseIPDB runs only when a key is configured,
is cached 24 h in Redis and limited to 5 lookups per batch. Private addresses are never looked up.

## D-025 ICS sensor: snap7 server + own S7 parser + own Modbus server
python-snap7 3.x ships a pure-Python S7 server that answers like a real CPU (reads, writes,
SZL, STOP/START, block transfer) but only exposes read/write callbacks. We subclass it and observe
every raw PDU with our own bounds-checked parser (fuzzed in tests) before delegating, so STOP,
program upload/download and SZL reads are all reported. The dependency is pinned to 3.6.x because
the hook is a private method. Modbus/TCP is a small asyncio server with a simulated register
bank (writes take effect, inputs drift like process values), strict MBAP length checks, idle
timeouts and per-connection request caps. ICS rules: S7 STOP (critical), program transfer
(critical), S7/Modbus writes (high), reconnaissance threshold (medium).

## D-026 Sensor egress: host firewall on a fixed subnet (not Docker internal networks)
We prototyped an egress relay with the honeypot on an `internal: true` network. Egress was
blocked, but Docker cannot publish ports from a container attached only to an internal network
(verified: the published port was unreachable), and a honeypot must accept inbound traffic. The
generated compose snippet therefore puts the sensor on a dedicated bridge (`hn-sensor0`,
172.31.250.0/24) and docs/DEPLOY.md gives `DOCKER-USER` iptables rules that drop all egress from
that subnet except to the API. Independently, the sensors never initiate connections other than
to the API, and refuse a plain-HTTP API URL for public hosts (`HN_ALLOW_INSECURE_API` to override).
