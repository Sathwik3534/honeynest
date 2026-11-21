"""Request dependencies: DB session, Redis, authenticated tenant context, RBAC."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Annotated, Any

from fastapi import Depends, HTTPException, Request, status
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_session
from app.models import Membership, Org, Role, User
from app.redis import get_redis
from app.security import decode_access_token

ACCESS_COOKIE = "hn_access"
REFRESH_COOKIE = "hn_refresh"
CSRF_COOKIE = "hn_csrf"

SessionDep = Annotated[AsyncSession, Depends(get_session)]


def redis_dep() -> Redis:
    return get_redis()


RedisDep = Annotated[Redis, Depends(redis_dep)]


@dataclass(frozen=True)
class AuthContext:
    """Who is calling and on behalf of which tenant. ``org_id`` scopes every query."""

    user: User
    org: Org
    role: Role

    @property
    def org_id(self) -> uuid.UUID:
        return self.org.id

    @property
    def user_id(self) -> uuid.UUID:
        return self.user.id


def client_ip(request: Request) -> str | None:
    # uvicorn --proxy-headers rewrites request.client from X-Forwarded-For set by our proxy.
    return request.client.host if request.client else None


def _extract_token(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.cookies.get(ACCESS_COOKIE)


_UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Not authenticated",
    headers={"WWW-Authenticate": "Bearer"},
)


async def get_auth(request: Request, session: SessionDep) -> AuthContext:
    token = _extract_token(request)
    claims = decode_access_token(token) if token else None
    if claims is None:
        raise _UNAUTHENTICATED
    # Membership is re-checked on every request so role changes/removals apply immediately.
    row = (
        await session.execute(
            select(User, Org, Membership.role)
            .join(Membership, Membership.user_id == User.id)
            .join(Org, Org.id == Membership.org_id)
            .where(User.id == claims.user_id, Org.id == claims.org_id, User.is_active.is_(True))
        )
    ).first()
    if row is None:
        raise _UNAUTHENTICATED
    user, org, role = row
    ctx = AuthContext(user=user, org=org, role=Role(role))
    request.state.auth = ctx
    # Per-user API budget: bounds scraping and expensive queries even for valid sessions.
    from app.config import get_settings
    from app.redis import rate_limit

    if not await rate_limit(get_redis(), f"api:user:{user.id}", get_settings().api_rate_per_minute):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS, "Rate limit exceeded", headers={"Retry-After": "60"}
        )
    return ctx


AuthDep = Annotated[AuthContext, Depends(get_auth)]


def require_role(minimum: Role) -> Callable[[AuthContext], Coroutine[Any, Any, AuthContext]]:
    async def checker(ctx: AuthDep) -> AuthContext:
        if ctx.role.rank < minimum.rank:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient role")
        if ctx.org.is_demo and minimum.rank > Role.viewer.rank:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Demo organization is read-only")
        return ctx

    return checker


AdminDep = Annotated[AuthContext, Depends(require_role(Role.admin))]
OwnerDep = Annotated[AuthContext, Depends(require_role(Role.owner))]
