# HoneyNest

**Multi-tenant Honeypot-as-a-Service.** Sign up, create a sensor, run one `docker run`
command on a spare host, and watch real attacks arrive live: SSH brute force and post-login
commands, web exploit probes, and Siemens S7 / Modbus tampering against a fake PLC. Events are
enriched (GeoIP/ASN, optional AbuseIPDB), classified by a rule engine, and turned into alerts
delivered by email and Telegram.

> Built like the security product it is: tenant isolation tested on every endpoint, signed and
> replay-protected ingestion, sandboxed sensors, a strict nonce CSP around attacker-controlled
> data, and a [threat model](docs/THREAT_MODEL.md) mapping every mitigation to code.

## Why

Honeypots are the cheapest high-signal intrusion telemetry there is: nobody legitimate ever
touches them. Running them well is fiddly (safe emulation, collection, enrichment, alerting,
multi-tenancy). HoneyNest packages that into a deploy-in-one-command service.

## Architecture

```mermaid
flowchart LR
  subgraph Sensor hosts
    S1[SSH sensor<br/>fake shell]
    S2[HTTP sensor<br/>fake admin panels]
    S3[ICS sensor<br/>S7comm + Modbus]
  end
  A((Attackers)) --> S1 & S2 & S3
  S1 & S2 & S3 -- "HMAC-signed batches (HTTPS)" --> API
  subgraph Platform
    W[Next.js dashboard<br/>nonce CSP] -- "/api proxy" --> API[FastAPI]
    API --> PG[(Postgres + TimescaleDB)]
    API -- enqueue ids --> RD[(Redis)]
    RD --> WK[Celery worker<br/>enrich, detect, alert]
    WK --> PG
    WK -- pub/sub --> RD
    RD -- SSE --> API
  end
  WK --> N[Email / Telegram]
  U((Users)) --> W
```

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · API: [docs/API.md](docs/API.md) ·
Deployment: [docs/DEPLOY.md](docs/DEPLOY.md) · Decisions: [docs/DECISIONS.md](docs/DECISIONS.md)

## Screenshots

| Overview | Live feed | Alerts & rules |
|---|---|---|
| _docs/screenshots/overview.png_ | _docs/screenshots/live.png_ | _docs/screenshots/alerts.png_ |

(Placeholders: run the quickstart and open the demo to see the real thing.)

## Quickstart (local, Docker)

```bash
cp .env.example .env
docker compose up -d --build          # db, redis, migrations, api, worker, web, mailpit
open http://localhost:3000            # sign up, or open /demo after seeding
```

Seed the public read-only demo (a week of synthetic attacks, ~6.5k events, alerts) and point
local sensors at it:

```bash
make seed                              # = cd backend && uv run python -m scripts.seed
cd backend && uv run python -m scripts.seed --reset --write-env   # also writes sensor keys to .env
docker compose --profile sensors up -d  # ssh :2222, http :8080, s7 :10102, modbus :5020
make simulate                          # fire harmless SSH/HTTP/ICS attacks at them
```

Then open **http://localhost:3000/demo** and watch the live feed. Dev email (verification,
invites, alerts) is captured by Mailpit at http://localhost:8025.

### Develop without Docker for the app

```bash
docker compose up -d db redis
cd backend  && uv sync && uv run alembic upgrade head && uv run uvicorn app.main:app --reload
cd backend  && uv run celery -A app.worker.celery_app worker -B -l INFO   # another shell
cd frontend && npm ci && npm run dev
```

## Deploying a sensor

0. Publish the sensor image somewhere your sensor hosts can pull from (nothing is pushed to a
   public registry for you), and set `HN_SENSOR_IMAGE` so generated commands reference it:
   `docker build -t ghcr.io/<you>/honeynest-sensor:0.1.0 sensors && docker push …`
1. In the dashboard: **Sensors → New sensor**, pick SSH, HTTP or ICS.
2. Copy the generated hardened command (the key is shown once):

```bash
docker run -d --name honeynest-ssh-1a2b3c4d --restart unless-stopped \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=16m --cap-drop ALL \
  --security-opt no-new-privileges:true --user 10001:10001 \
  --pids-limit 128 --memory 256m --cpus 0.5 -p 22:2222 \
  -e HN_API_URL=https://honeynest.example.com -e HN_SENSOR_KEY=hnk_… \
  ghcr.io/honeynest/sensor:latest ssh
```

3. Run it on a **separate, disposable host**, and pin the host's egress to your API with the
   firewall rules in [docs/DEPLOY.md](docs/DEPLOY.md#lock-down-sensor-egress). The sensor appears
   online within 30 s. Rotate the key from the dashboard if it's ever exposed.

| Sensor | Container ports → typical host ports | Emulates |
|---|---|---|
| `ssh` | 2222 → 22 | OpenSSH banner, weak-credential logins, scripted shell |
| `http` | 8080 → 80 | Admin login panels, canary `.env`, scanner targets |
| `ics` | 10102 → 102, 5020 → 502 | Siemens S7 PLC (snap7) + Modbus/TCP register bank |

## Features

- **Auth & tenancy:** argon2id, short JWT + rotating refresh tokens with reuse detection,
  httpOnly cookies + CSRF, email verification, owner/admin/viewer RBAC, invites, audit log.
- **Ingestion:** per-sensor HMAC signing, nonce replay protection, rate limits, schema
  validation, batched inserts into a TimescaleDB hypertable (compression + retention).
- **Enrichment:** GeoIP city/ASN (GeoLite2 or DB-IP Lite in `data/geoip`, optional), AbuseIPDB
  (optional), per-tenant attacker profiles.
- **Detection:** 12 built-in rules (brute force, malware download, exploit payloads,
  persistence, miners, scanners, S7 STOP, PLC program transfer, ICS writes/recon), tunable per
  org, plus custom substring rules. Deduplicated alerts, email + Telegram with throttling.
- **Dashboard:** live SSE feed, world map, time series, top IPs/countries/usernames/passwords/
  commands/paths, per-sensor drill-down, SSH session replay, search + CSV export, attackers.
- **Demo & billing:** public read-only demo org; Stripe test-mode subscriptions gating sensor
  count.

## Load test results

k6, signed 100-event batches, single laptop (Docker Desktop, 16 vCPU), 4 API workers, 8 Celery
processes. Full method and the fixes it drove: [loadtest/RESULTS.md](loadtest/RESULTS.md).

| Scenario | Events/s | p95 latency | Errors |
|---|---:|---:|---:|
| Sustained 50 batches/s | 4,980 | **68 ms** | 0 % |
| Sustained 70 batches/s | 6,966 | **121 ms** | 0 % |
| Saturation (20 concurrent senders) | **9,822** | 552 ms (queueing) | 0 % |
| Enrichment + detection drain | **~7,400** | — | — |

## Security notes

- Attacker data is rendered only as text (`<Untrusted>`), behind a per-request nonce CSP with
  `strict-dynamic`; a Playwright test proves stored-XSS payloads stay inert.
- Every tenant query is scoped server-side; cross-tenant ids return 404 (tests cover sensors,
  events, sessions, stats, alerts, rules, attackers, audit, SSE channels).
- Sensors never execute input, run non-root on a read-only rootfs with no capabilities, and refuse
  plain-HTTP API URLs for public hosts.
- The API refuses to start in production with development secrets or non-`Secure` cookies.
- CI: ruff, mypy (strict), pytest on SQLite **and** TimescaleDB, vitest, Playwright, bandit,
  pip-audit, npm audit, gitleaks (full history), Trivy image scans, Dependabot.
- Full analysis: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). Only deploy sensors on
  infrastructure you own.

## Repository layout

```
backend/    FastAPI API, Celery worker, Alembic migrations, tests, seed script
sensors/    SSH / HTTP / ICS honeypots (one image, type chosen by argument), tests
frontend/   Next.js 16 dashboard (App Router, TypeScript strict, Tailwind, shadcn-style UI)
scripts/    simulate_attacks.py
loadtest/   k6 script + results
docs/       architecture, API, deploy, decisions, threat model
```
