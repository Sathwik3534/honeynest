# Load test results

Measured 2026-11-21 with [`k6_ingest.js`](k6_ingest.js) against the docker-compose stack.

**Environment:** a single laptop running Docker Desktop on Windows 11 (WSL2 VM: 16 vCPU, 7.4 GB
RAM). Postgres 16 + TimescaleDB 2.17, Redis 7.4, API with 4 uvicorn workers
(`WEB_CONCURRENCY=4`), Celery with 8 processes (`WORKER_CONCURRENCY=8`). k6 runs in a container on
the same Docker network. Each request is one HMAC-signed batch of **100 events** (75% SSH failed
logins, 25% commands, random source IPs), so every request also exercises signature
verification, nonce replay protection, schema validation, the batched insert and enqueueing.
The per-sensor rate limit was lifted for the run (`HN_INGEST_RATE_PER_MINUTE=100000000`).

## Ingestion API

| Scenario | Events/s accepted | p50 | p95 | p99 | Errors |
|---|---:|---:|---:|---:|---:|
| Sustained 50 batches/s (open model) | **4,980** | 53 ms | **68 ms** | 118 ms | 0 % |
| Sustained 70 batches/s (open model) | **6,966** | 63 ms | **121 ms** | 185 ms | 0 % |
| Saturation, 20 concurrent senders (closed model) | **9,822** (max) | 93 ms | 552 ms | 614 ms | 0 % |

At saturation latency is dominated by queueing (average 201 ms ≈ 20 in-flight ÷ 98 req/s, i.e.
Little's law), so the open-model rows are the meaningful latency numbers.

## Processing pipeline (enrichment + detection + live-feed publish)

| Worker setup | Drain rate |
|---|---:|
| 2 processes, one COUNT query per source IP per threshold rule (before) | ~1,500 events/s |
| 8 processes, one grouped query per threshold rule (after) | **~7,400 events/s** |

## What the load test changed

1. **Hot-row contention on `sensors`**: every batch updated the sensor's `last_seen_at` and
   `event_count`, serialising concurrent requests on one row lock. Counts now accumulate in Redis
   and are flushed at most every 5 s per sensor.
2. **Single API process** → `WEB_CONCURRENCY` (default 2, 4 in the run above).
3. **N+1 queries in threshold detection** (one COUNT per distinct IP) → one `GROUP BY src_ip`
   query per rule; worker concurrency is configurable (`WORKER_CONCURRENCY`).

Baseline before these fixes (1 API process): 3,266 events/s, p95 807 ms at 20 concurrent senders.

## Reproduce

```bash
HN_INGEST_RATE_PER_MINUTE=100000000 WEB_CONCURRENCY=4 WORKER_CONCURRENCY=8 docker compose up -d
# max throughput
docker run --rm -i --network honeynest_default -e API=http://api:8000 -e VUS=20 \
  -v "$PWD/loadtest:/scripts" grafana/k6:0.57.0 run /scripts/k6_ingest.js
# latency at a fixed rate (batches/second)
docker run --rm -i --network honeynest_default -e API=http://api:8000 -e RATE=50 \
  -v "$PWD/loadtest:/scripts" grafana/k6:0.57.0 run /scripts/k6_ingest.js
```
