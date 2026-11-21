"""Authentication: signup, login, rotating refresh tokens, logout, email verification."""

from __future__ import annotations

import logging
import re
import secrets
import uuid
from datetime import timedelta

from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.deps import (
    ACCESS_COOKIE,
    CSRF_COOKIE,
    REFRESH_COOKIE,
    AuthDep,
    RedisDep,
    SessionDep,
    client_ip,
)
from app.mailer import send_email
from app.models import AuditLog, Membership, Org, RefreshToken, Role, User, utcnow
from app.redis import rate_limit
from app.schemas import (
    LoginIn,
    MembershipOut,
    MeOut,
    OrgOut,
    SignupIn,
    SwitchOrgIn,
    VerifyEmailIn,
)
from app.security import (
    create_access_token,
    hash_password,
    new_opaque_token,
    password_needs_rehash,
    sha256_hex,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])
log = logging.getLogger("honeynest.auth")
REFRESH_PATH = "/api/v1/auth"


# ------------------------------------------------------------------------------------- helpers


def _slugify(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "org"
    return f"{base}-{secrets.token_hex(3)}"


def _set_cookie(
    response: Response, key: str, value: str, max_age: int, *, http_only: bool, path: str = "/"
) -> None:
    s = get_settings()
    response.set_cookie(
        key,
        value,
        max_age=max_age,
        path=path,
        domain=s.cookie_domain,
        secure=s.cookie_secure,
        httponly=http_only,
        samesite="strict",
    )


def _clear_cookies(response: Response) -> None:
    s = get_settings()
    for key, path in ((ACCESS_COOKIE, "/"), (REFRESH_COOKIE, REFRESH_PATH), (CSRF_COOKIE, "/")):
        response.delete_cookie(
            key, path=path, domain=s.cookie_domain, secure=s.cookie_secure, samesite="strict"
        )


async def _issue_session(
    session: SessionDep,
    response: Response,
    request: Request,
    user: User,
    org_id: uuid.UUID,
    family_id: uuid.UUID | None = None,
) -> None:
    """Issue a fresh access token + refresh token (+ CSRF token) as cookies."""
    s = get_settings()
    refresh = new_opaque_token()
    session.add(
        RefreshToken(
            user_id=user.id,
            org_id=org_id,
            family_id=family_id or uuid.uuid4(),
            token_hash=sha256_hex(refresh),
            expires_at=utcnow() + timedelta(seconds=s.refresh_token_ttl_seconds),
            user_agent=(request.headers.get("user-agent") or "")[:256],
        )
    )
    _set_cookie(
        response,
        ACCESS_COOKIE,
        create_access_token(user.id, org_id),
        s.access_token_ttl_seconds,
        http_only=True,
    )
    _set_cookie(
        response,
        REFRESH_COOKIE,
        refresh,
        s.refresh_token_ttl_seconds,
        http_only=True,
        path=REFRESH_PATH,
    )
    # Double-submit CSRF token: readable by our JS, echoed in X-CSRF-Token on unsafe requests.
    _set_cookie(
        response, CSRF_COOKIE, new_opaque_token(18), s.refresh_token_ttl_seconds, http_only=False
    )


async def _me(session: SessionDep, user: User, org: Org, role: Role) -> MeOut:
    rows = (
        await session.execute(
            select(Org, Membership.role)
            .join(Membership, Membership.org_id == Org.id)
            .where(Membership.user_id == user.id)
            .order_by(Org.name)
        )
    ).all()
    return MeOut(
        id=user.id,
        email=user.email,
        email_verified=user.email_verified,
        org=OrgOut.model_validate(org),
        role=role,
        orgs=[MembershipOut(org=OrgOut.model_validate(o), role=r) for o, r in rows],
    )


async def _auth_rate_limit(redis: RedisDep, request: Request, email: str | None = None) -> None:
    limit = get_settings().auth_rate_per_minute
    ok = await rate_limit(redis, f"auth:ip:{client_ip(request)}", limit)
    if ok and email:
        ok = await rate_limit(redis, f"auth:email:{sha256_hex(email)}", limit // 2 or 1)
    if not ok:
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many attempts, slow down",
            headers={"Retry-After": "60"},
        )


async def _send_verification(email: str, token: str) -> None:
    url = f"{get_settings().app_url}/verify-email?token={token}"
    await send_email(
        [email],
        "Verify your HoneyNest account",
        f"Welcome to HoneyNest.\n\nConfirm your email address:\n{url}\n",
    )


# -------------------------------------------------------------------------------------- routes


@router.post("/signup", response_model=MeOut, status_code=status.HTTP_201_CREATED)
async def signup(
    body: SignupIn,
    request: Request,
    response: Response,
    session: SessionDep,
    redis: RedisDep,
    background: BackgroundTasks,
) -> MeOut:
    email = body.email.lower()
    await _auth_rate_limit(redis, request, email)
    verify_token = new_opaque_token()
    user = User(
        email=email,
        password_hash=hash_password(body.password),
        verification_token_hash=sha256_hex(verify_token),
    )
    org = Org(name=body.org_name, slug=_slugify(body.org_name))
    session.add_all([user, org])
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        # Don't confirm which emails are registered beyond what's unavoidable at signup.
        raise HTTPException(status.HTTP_409_CONFLICT, "Unable to create account") from None
    session.add(Membership(user_id=user.id, org_id=org.id, role=Role.owner))
    await _issue_session(session, response, request, user, org.id)
    await session.commit()
    background.add_task(_send_verification, email, verify_token)
    return await _me(session, user, org, Role.owner)


@router.post("/login", response_model=MeOut)
async def login(
    body: LoginIn,
    request: Request,
    response: Response,
    session: SessionDep,
    redis: RedisDep,
) -> MeOut:
    email = body.email.lower()
    await _auth_rate_limit(redis, request, email)
    user = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if (
        not verify_password(user.password_hash if user else None, body.password)
        or user is None
        or not user.is_active
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)

    q = (
        select(Org, Membership.role)
        .join(Membership, Membership.org_id == Org.id)
        .where(Membership.user_id == user.id)
    )
    if body.org_id:
        q = q.where(Org.id == body.org_id)
    row = (await session.execute(q.order_by(Membership.created_at).limit(1))).first()
    if row is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No organization membership")
    org, role = row
    await _issue_session(session, response, request, user, org.id)
    session.add(
        AuditLog(
            org_id=org.id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.login",
            ip=client_ip(request),
            details={"user_agent": (request.headers.get("user-agent") or "")[:200]},
        )
    )
    await session.commit()
    return await _me(session, user, org, Role(role))


@router.post("/refresh", response_model=MeOut)
async def refresh(request: Request, response: Response, session: SessionDep) -> MeOut:
    raw = request.cookies.get(REFRESH_COOKIE)
    if not raw:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "No refresh token")
    token = (
        await session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == sha256_hex(raw)).with_for_update()
        )
    ).scalar_one_or_none()
    now = utcnow()
    if token is None or token.expires_at <= now:
        _clear_cookies(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")
    if token.used_at is not None or token.revoked_at is not None:
        # Reuse of a rotated token => likely theft. Kill the whole family (all descendants).
        await session.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == token.family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        await session.commit()
        log.warning(
            "refresh token reuse detected user=%s family=%s", token.user_id, token.family_id
        )
        _clear_cookies(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token reuse detected")

    row = (
        await session.execute(
            select(User, Org, Membership.role)
            .join(Membership, Membership.user_id == User.id)
            .join(Org, Org.id == Membership.org_id)
            .where(User.id == token.user_id, Org.id == token.org_id, User.is_active.is_(True))
        )
    ).first()
    if row is None:
        token.revoked_at = now
        await session.commit()
        _clear_cookies(response)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Session no longer valid")
    user, org, role = row
    token.used_at = now
    await _issue_session(session, response, request, user, org.id, family_id=token.family_id)
    await session.commit()
    return await _me(session, user, org, Role(role))


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(request: Request, response: Response, session: SessionDep) -> Response:
    raw = request.cookies.get(REFRESH_COOKIE)
    if raw:
        token = (
            await session.execute(
                select(RefreshToken).where(RefreshToken.token_hash == sha256_hex(raw))
            )
        ).scalar_one_or_none()
        if token:
            await session.execute(
                update(RefreshToken)
                .where(RefreshToken.family_id == token.family_id, RefreshToken.revoked_at.is_(None))
                .values(revoked_at=utcnow())
            )
            await session.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    _clear_cookies(response)
    return response


@router.get("/me", response_model=MeOut)
async def me(ctx: AuthDep, session: SessionDep) -> MeOut:
    return await _me(session, ctx.user, ctx.org, ctx.role)


@router.post("/switch-org", response_model=MeOut)
async def switch_org(
    body: SwitchOrgIn,
    ctx: AuthDep,
    request: Request,
    response: Response,
    session: SessionDep,
) -> MeOut:
    row = (
        await session.execute(
            select(Org, Membership.role)
            .join(Membership, Membership.org_id == Org.id)
            .where(Membership.user_id == ctx.user_id, Org.id == body.org_id)
        )
    ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    org, role = row
    await _issue_session(session, response, request, ctx.user, org.id)
    await session.commit()
    return await _me(session, ctx.user, org, Role(role))


@router.post("/verify-email", status_code=status.HTTP_204_NO_CONTENT)
async def verify_email(body: VerifyEmailIn, session: SessionDep) -> Response:
    user = (
        await session.execute(
            select(User).where(User.verification_token_hash == sha256_hex(body.token))
        )
    ).scalar_one_or_none()
    if user is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or used token")
    user.email_verified = True
    user.verification_token_hash = None
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/demo", response_model=MeOut)
async def demo_login(
    request: Request, response: Response, session: SessionDep, redis: RedisDep
) -> MeOut:
    """Public, read-only demo session (viewer in the seeded demo org). Off unless HN_DEMO_MODE."""
    s = get_settings()
    if not s.demo_mode:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Demo mode is disabled")
    await _auth_rate_limit(redis, request)
    row = (
        await session.execute(
            select(User, Org, Membership.role)
            .join(Membership, Membership.user_id == User.id)
            .join(Org, Org.id == Membership.org_id)
            .where(
                Org.slug == s.demo_org_slug, Org.is_demo.is_(True), Membership.role == Role.viewer
            )
            .limit(1)
        )
    ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Demo data not seeded")
    user, org, role = row
    await _issue_session(session, response, request, user, org.id)
    await session.commit()
    return await _me(session, user, org, Role(role))
