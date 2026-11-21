# HoneyNest Threat Model

HoneyNest is a security product that *invites* attackers in. This document lists what we protect,
where trust changes hands, the STRIDE threats at each boundary, and the mitigation in the code
(with file references) or the residual risk we accept. Decision records live in
[DECISIONS.md](DECISIONS.md).

## 1. Assets

| Asset | Why it matters |
|---|---|
| Tenant event data (IPs, credentials typed by attackers, commands, payloads) | Confidential to the tenant; may reveal their infrastructure and exposure |
| User accounts, sessions, refresh tokens | Account takeover → access to a tenant |
| Sensor credentials (`hnk_…` keys) and `HN_SENSOR_SECRET_KEY` | Forged or poisoned telemetry; master key derives every sensor secret |
| `HN_JWT_SECRET` | Forging access tokens for any user/org |
| Alert channels (SMTP creds, Telegram bot token, recipient lists) | Spam/phishing from a trusted sender; data exfiltration |
| Sensor hosts | Must not become a pivot or a launch pad for attacks on third parties |
| Service availability | Alerting is only useful if the pipeline keeps up under attack traffic |
| Audit log | Accountability for admin actions |

## 2. Actors

- **Internet attackers** hitting sensors (the expected, hostile, high-volume input).
- **Attackers targeting the platform**: the web app/API, other tenants' data, sensor keys.
- **Malicious or compromised tenant user** (viewer/admin/owner) trying to escalate or cross tenants.
- **Compromised sensor host** holding a valid sensor key.
- **Operators** of the HoneyNest deployment (trusted, but actions are audited).

## 3. Architecture & trust boundaries

```mermaid
flowchart LR
  A[Internet attacker] -- "TB1: raw SSH/HTTP/S7/Modbus" --> S[Sensor container]
  S -- "TB2: HMAC-signed HTTPS" --> API[FastAPI]
  U[Browser] -- "TB3: HTTPS, cookies + CSRF" --> W[Next.js web / proxy] --> API
  API --> DB[(Postgres + Timescale)]
  API --> R[(Redis)]
  R --> WK[Celery worker] --> DB
  WK -- "TB4: outbound" --> EXT[SMTP / Telegram / AbuseIPDB]
  WK -- pub/sub --> R -- SSE --> API
```

- **TB1** attacker → sensor: everything is hostile and unbounded.
- **TB2** sensor → API: the sensor host is outside our control; its key may be stolen.
- **TB3** browser → app: classic web boundary, plus *attacker-controlled data* rendered inside it.
- **TB4** worker → third parties: outbound requests with secrets.
- **Tenant boundary** (logical, inside DB/Redis): org A must never observe org B.

## 4. STRIDE analysis

### TB1 — Attacker ↔ Sensor

| Threat | Mitigation |
|---|---|
| **E**levation: escape the emulation / RCE in the sensor | Sensors are low-interaction by construction: scripted `FakeShell`, no `subprocess`, no real FS, `wget`/`curl` print fake DNS errors (`sensors/honeynest_sensor/ssh/shell.py`). Port/X11/agent forwarding and SCP refused (`ssh/server.py`). |
| **E**levation: container escape after RCE | Non-root uid 10001, read-only rootfs, `noexec` tmpfs, `--cap-drop ALL`, `no-new-privileges`, pids/mem/CPU limits (`backend/app/api/sensors.py::deploy_commands`, `sensors/Dockerfile`). |
| **T**ampering: sensor used as a pivot / to attack third parties | No code path opens outbound connections except to the API; dedicated bridge subnet + `DOCKER-USER` egress rules (DEPLOY.md). API URL must be HTTPS for public hosts (`config.check_api_url`). |
| **D**oS: floods, huge inputs, slowloris | SSH: 6 auth attempts, 10-min session cap, 200 commands, 4 KB lines. HTTP: 64 KB body cap. Modbus: MBAP length checks, 60 s idle timeout, 1000 requests/conn, 64 conns. S7: 32 clients. Reporter queue is bounded (drops oldest, counted). Container resource limits. |
| **T**ampering: malformed protocol data crashes parsers | S7 and Modbus parsers are bounds-checked and fuzzed in tests (`tests/test_ics.py`); a crash in observation never breaks emulation. |
| **I**nfo disclosure: honeypot fingerprinting | Accepted risk (low-interaction honeypots are detectable). Mitigated cosmetically: realistic banners, `HN_SSH_HOST_KEY` for stable host keys. |

### TB2 — Sensor → API (ingestion)

| Threat | Mitigation |
|---|---|
| **S**poofing: forged events for a tenant | Per-sensor HMAC-SHA256 over `ts.nonce.body`; secret derived from `key_id` with the server master key and never stored (`app/security.py`, D-006). Signature checked before parsing or DB access (`app/api/ingest.py`). |
| **T**ampering / replay | Timestamp window ±5 min, single-use nonce in Redis (`SET NX`), body covered by the MAC. |
| **S**poofing with a stolen key | Key rotation invalidates instantly; keys shown once; rotation audited. Residual: a stolen key can inject events into *that* tenant until rotated. |
| **D**oS: event floods | 1 MB body cap (streaming-aware middleware), 500 events/batch, per-sensor event-count rate limit, batched inserts, async processing queue. |
| **T**ampering: hostile content (NUL bytes, huge strings, deep JSON) | Structural fields strictly validated; attacker text truncated and NUL-escaped; `data` depth/size capped (`app/ingest_schemas.py`, D-012). |
| **E**levation: tenant chosen by payload | `org_id`/`sensor_id` come only from the authenticated key, never from the body (extra fields rejected). |

### TB3 — Browser ↔ Web/API

| Threat | Mitigation |
|---|---|
| **E**levation via **stored XSS** from attacker data (top risk) | All attacker strings render through `<Untrusted>` as text, control/bidi chars made visible (`frontend/src/components/untrusted.tsx`); ESLint bans `dangerouslySetInnerHTML`/`innerHTML`; per-request nonce CSP with `strict-dynamic` (`src/proxy.ts`); live-feed messages shape-checked; Playwright test ingests XSS payloads and asserts nothing runs. |
| **S**poofing: credential stuffing / brute force | argon2id, constant-ish timing for unknown users, per-IP and per-email rate limits, generic errors. |
| **S**poofing: session theft | httpOnly + `SameSite=Strict` (+`Secure` in prod) cookies; 15-min access JWT (alg pinned, issuer checked); rotating refresh tokens with family-wide revocation on reuse (D-007). |
| **T**ampering: CSRF | Double-submit token header on every unsafe cookie request + `Origin` allow-list (`app/middleware.py`). |
| **I**nfo disclosure: cross-tenant reads (IDOR) | Every tenant query filters `org_id` server-side (`app/tenancy.py`); cross-tenant ids return 404; membership re-checked per request; SSE subscribes only to the caller's org channel. Tested in `test_tenancy.py`, `test_ingest.py`, `test_detection.py`. |
| **E**levation: RBAC bypass | `require_role` dependencies; admins can't grant above their role; last owner can't be removed; demo org read-only. |
| **E**levation: invite hijack | Invites bound to email, require verified address, single use, 7-day expiry. |
| **T**ampering: CSV/formula injection in exports | Cells starting with `= + - @ \t \r` prefixed with `'` (`app/api/events.py::csv_safe`). |
| **T**ampering: open redirect after login | `safeNext` allows only same-site relative paths (unit tested). |
| **I**nfo disclosure: clickjacking, sniffing, referrer leaks | `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, strict referrer policy, COOP; no third-party map tiles/fonts at runtime. |
| **S**poofing: client IP spoofing via `X-Forwarded-For` | Uvicorn trusts forwarded headers only from `FORWARDED_ALLOW_IPS` (the proxy) — found and fixed in the Phase 7 hardening pass. |
| **D**oS: expensive queries, scraping, stream exhaustion | Per-user API budget (1200/min), CSV export limit, page sizes capped, stats window ≤30 days, ≤5 concurrent SSE streams per user via expiring leases (D-021), streams end after 10 min. |
| **R**epudiation | Audit log for logins, sensor create/rename/rotate/delete, member invite/role/remove/join, rule and alert-setting changes, alert status changes (with actor and IP). |

### TB4 — Worker → third parties

| Threat | Mitigation |
|---|---|
| **T**ampering: SSRF via configurable URLs | No tenant-supplied URLs: Telegram and AbuseIPDB hosts are fixed; Telegram chat id is pattern-validated; SMTP host is operator config. |
| **T**ampering: notification content injection | Plain text only; Telegram without `parse_mode`; email subject strips CR/LF (header injection). |
| **D**oS / spam: alert storms | Alert dedup per rule+IP within the window; ≤30 notifications/org/hour; severity floor per org; never sent twice. |
| **I**nfo disclosure: secrets in logs | Tokens never logged (Telegram errors log only the exception type); secrets are `SecretStr`. |
| **D**oS: ReDoS by tenants | Custom rules are substring-only; built-in regexes avoid nested quantifiers on ≤4 KB inputs (tested for linear time). |

### Platform / supply chain

| Threat | Mitigation |
|---|---|
| Weak or default secrets in prod | App refuses to boot with dev secrets or insecure cookies when `HN_ENV=prod` (`config.assert_production_safe`). Secrets only via env; `.env` git-ignored. |
| Vulnerable dependencies | Lockfiles (`uv.lock`, `package-lock.json`); CI runs `pip-audit`, `npm audit`, `bandit`, gitleaks and Trivy; Dependabot weekly. |
| Deserialization | Celery accepts JSON only (no pickle). |
| Container compromise of API/worker/web | Non-root, read-only rootfs, `cap_drop: ALL`, `no-new-privileges` in compose. |
| DB/Redis exposure | Bound to 127.0.0.1 in dev compose; private network + Redis password in prod (DEPLOY.md). |

## 5. Residual risks & future work

- **Database-level tenant isolation**: isolation is enforced in application queries (with tests),
  not Postgres Row-Level Security. RLS is the next defence-in-depth step.
- **Master-key blast radius**: compromise of `HN_SENSOR_SECRET_KEY` allows forging any sensor;
  rotating it invalidates all sensors at once (documented trade-off, D-006).
- **Poisoning with a stolen sensor key** until the tenant rotates it.
- **Sensor egress** relies on host firewall rules the operator must apply (DEPLOY.md).
- **Email verification is soft** (D-009); unverified users can use their own org.
- **No MFA/SSO** yet; recommended before handling high-value tenants.
- `style-src 'unsafe-inline'` is allowed for chart/map inline styles (scripts remain nonce-locked).
