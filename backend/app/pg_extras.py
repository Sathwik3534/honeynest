"""Postgres/TimescaleDB-specific DDL that SQLAlchemy metadata can't express.

Shared by the Alembic migrations and the Postgres test fixture so both build the same schema.
"""

from __future__ import annotations

from sqlalchemy import text
from sqlalchemy.engine import Connection

POSTGRES_EXTRA_DDL: list[str] = []


def apply_postgres_extras(conn: Connection) -> None:
    if conn.dialect.name != "postgresql":
        return
    for stmt in POSTGRES_EXTRA_DDL:
        conn.execute(text(stmt))
