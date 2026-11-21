"""Postgres/TimescaleDB-specific DDL that SQLAlchemy metadata can't express.

Shared by the Alembic migrations and the Postgres test fixture so both build the same schema.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

POSTGRES_EXTRA_DDL: list[str] = [
    "CREATE EXTENSION IF NOT EXISTS timescaledb",
    # Timescale needs the partitioning column in every unique index.
    "ALTER TABLE events DROP CONSTRAINT IF EXISTS pk_events",
    "ALTER TABLE events ADD CONSTRAINT pk_events PRIMARY KEY (id, ts)",
    "SELECT create_hypertable('events', 'ts', chunk_time_interval => INTERVAL '1 day', "
    "if_not_exists => TRUE, migrate_data => TRUE)",
    "ALTER TABLE events SET (timescaledb.compress, timescaledb.compress_segmentby = 'org_id', "
    "timescaledb.compress_orderby = 'ts DESC, id DESC')",
    "SELECT add_compression_policy('events', INTERVAL '3 days', if_not_exists => TRUE)",
    # Hard ceiling; shorter per-plan retention is enforced by the worker.
    "SELECT add_retention_policy('events', INTERVAL '90 days', if_not_exists => TRUE)",
]


def apply_postgres_extras(conn: Connection) -> None:
    if conn.dialect.name != "postgresql":
        return
    for stmt in POSTGRES_EXTRA_DDL:
        conn.execute(text(stmt))
