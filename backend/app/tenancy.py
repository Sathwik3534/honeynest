"""Tenant-scoped data access helpers and the audit log writer."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException, Request, status
from sqlalchemy import Select, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from app.deps import AuthContext, client_ip
from app.models import AuditLog


def scoped[T](model: type[T], ctx: AuthContext) -> Select[T]:
    """``SELECT model WHERE org_id = caller's org``. Use this for every tenant table query."""
    org_col: InstrumentedAttribute[uuid.UUID] = model.org_id  # type: ignore[attr-defined]
    return select(model).where(org_col == ctx.org_id)


async def get_owned_or_404[T](
    session: AsyncSession, model: type[T], obj_id: uuid.UUID, ctx: AuthContext
) -> T:
    """Fetch by id *within the caller's org*. Other tenants' rows are indistinguishable from
    missing rows (404, never 403) so IDs can't be probed across tenants."""
    id_col: InstrumentedAttribute[uuid.UUID] = model.id  # type: ignore[attr-defined]
    obj = (await session.execute(scoped(model, ctx).where(id_col == obj_id))).scalar_one_or_none()
    if obj is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    return obj


def audit(
    session: AsyncSession,
    ctx: AuthContext,
    action: str,
    *,
    target_type: str | None = None,
    target_id: object | None = None,
    details: dict[str, Any] | None = None,
    request: Request | None = None,
) -> None:
    """Append an audit record in the caller's transaction (committed with the change itself)."""
    session.add(
        AuditLog(
            org_id=ctx.org_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.user.email,
            action=action,
            target_type=target_type,
            target_id=str(target_id) if target_id is not None else None,
            details=details or {},
            ip=client_ip(request) if request else None,
        )
    )
