# Architecture

## Components

| Component | Tech | Responsibility |
|---|---|---|
| **Sensors** (`sensors/`) | Python 3.12, asyncssh, aiohttp, python-snap7 | Emulate SSH, HTTP and ICS services; record every interaction; ship signed batches. One image, `honeynest-sensor <ssh\|http\|ics>`. |
| **API** (`backend/app`) | FastAPI, SQLAlchemy 2 (async), asyncpg, Pydantic 2 | Auth, tenancy, sensor management, ingestion, queries, stats, SSE, billing. |
| **Worker** (`backend/app/worker.py`) | Celery on Redis | Enrichment, detection, alert delivery, sensor-offline sweep, retention. |
| **Database** | Postgres 16 + TimescaleDB | Relational data + `events` hypertable (1-day chunks, compression after 3 days, 90-day cap). |
| **Redis** | Redis 7 | Celery broker, rate limits, replay nonces, SSE leases, live-feed pub/sub, caches. |
| **Web** (`frontend/`) | Next.js 16 App Router, React 19, Tailwind 4, SWR, Recharts, Leaflet | Dashboard; proxies `/api/*` to the API so cookies are first-party. |

## Event lifecycle

```mermaid
sequenceDiagram
  participant Att as Attacker
  participant Sen as Sensor
  participant API as API /ingest/events
  participant DB as Postgres/Timescale
  participant R as Redis
  participant W as Worker
  participant UI as Browser (SSE)

  Att->>Sen: SSH login / HTTP probe / S7 STOP
  Sen->>Sen: build event, cap fields, queue (bounded)
  Sen->>API: POST batch (≤500) + X-HN-Key-Id/Timestamp/Nonce/Signature
  API->>API: verify HMAC over raw body, skew, nonce (SET NX), rate limit
  API->>DB: INSERT … RETURNING id (one statement)
  API->>R: enqueue process_events(ids)
  API-->>Sen: 202 {accepted}
  R->>W: task
  W->>DB: load events, GeoIP/ASN, upsert attackers
  W->>DB: run rules → tags, classifications, alerts (dedup)
  W->>DB: COMMIT
  W->>R: PUBLISH hn:feed:{org} (events, alerts)
  R-->>API: subscriber for that org only
  API-->>UI: text/event-stream
  W->>W: deliver_alert task → email / Telegram
```

## Data model (simplified)

```mermaid
erDiagram
  ORG ||--o{ MEMBERSHIP : has
  USER ||--o{ MEMBERSHIP : has
  ORG ||--o{ SENSOR : owns
  ORG ||--o{ DETECTION_RULE : configures
  ORG ||--o{ ALERT : raises
  ORG ||--o{ ATTACKER : tracks
  ORG ||--o{ AUDIT_LOG : records
  ORG ||--o{ INVITE : issues
  USER ||--o{ REFRESH_TOKEN : holds
  SENSOR ||--o{ EVENT : "reports (no FK; hypertable)"
```

Every tenant-owned table carries `org_id`. API handlers query through `scoped()` /
`get_owned_or_404()` (`app/tenancy.py`), which filter by the caller's org in SQL; the org comes
from the authenticated session, never from request input.

## Key design choices

All recorded with rationale in [DECISIONS.md](DECISIONS.md); the most load-bearing:

- **D-006** sensor secrets are derived from a master key, never stored.
- **D-007** cookie sessions with rotating refresh-token families and double-submit CSRF.
- **D-011/D-012** verify-before-parse ingestion; normalise attacker text, validate structure.
- **D-013** live feed = worker → Redis pub/sub → SSE, per-org channels.
- **D-018** dashboard XSS defence in depth (text-only rendering, lint bans, nonce CSP).
- **D-022/D-023** vetted regex built-ins, substring-only custom rules, deduplicated alerts.
- **D-025** ICS: snap7 server subclass + own fuzzed S7 parser, own Modbus server.
- **D-026** sensor egress pinned by host firewall on a fixed subnet.

## Scaling notes

- API is stateless: scale with `WEB_CONCURRENCY` and more replicas behind the proxy.
- Worker scales with `WORKER_CONCURRENCY` / more worker containers (one beat only).
- Ingestion cost per batch is one INSERT plus Redis operations; sensor stats are flushed from
  Redis at most every 5 s to avoid a hot-row lock.
- Measured on a laptop: ~9.8k events/s ingest, ~7.4k events/s processing
  ([loadtest/RESULTS.md](../loadtest/RESULTS.md)).
