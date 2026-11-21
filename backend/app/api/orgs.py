"""Organization membership, invites (RBAC) and the audit log."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.deps import AdminDep, AuthDep, OwnerDep, SessionDep
from app.mailer import send_email
from app.models import AuditLog, Invite, Membership, Org, Role, User, utcnow
from app.schemas import (
    AcceptInviteIn,
    AuditOut,
    InviteIn,
    InviteOut,
    MemberOut,
    OrgOut,
    Page,
    RoleUpdateIn,
)
from app.security import new_opaque_token, sha256_hex
from app.tenancy import audit, scoped

router = APIRouter(prefix="/org", tags=["org"])
invites_router = APIRouter(prefix="/invites", tags=["org"])


@router.get("", response_model=OrgOut)
async def get_org(ctx: AuthDep) -> OrgOut:
    return OrgOut.model_validate(ctx.org)


@router.get("/members", response_model=list[MemberOut])
async def list_members(ctx: AuthDep, session: SessionDep) -> list[MemberOut]:
    rows = (
        await session.execute(
            select(User.id, User.email, Membership.role, Membership.created_at)
            .join(Membership, Membership.user_id == User.id)
            .where(Membership.org_id == ctx.org_id)
            .order_by(Membership.created_at)
        )
    ).all()
    return [MemberOut(user_id=r[0], email=r[1], role=r[2], joined_at=r[3]) for r in rows]


@router.post("/invites", response_model=InviteOut, status_code=status.HTTP_201_CREATED)
async def create_invite(
    body: InviteIn,
    ctx: AdminDep,
    session: SessionDep,
    request: Request,
    background: BackgroundTasks,
) -> InviteOut:
    # Admins may only invite viewers/admins; only owners can create owners.
    if body.role.rank > ctx.role.rank:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Cannot grant a role above your own")
    token = new_opaque_token()
    invite = Invite(
        id=uuid.uuid4(),
        org_id=ctx.org_id,
        email=body.email.lower(),
        role=body.role,
        token_hash=sha256_hex(token),
        invited_by=ctx.user_id,
        expires_at=utcnow() + timedelta(days=7),
    )
    session.add(invite)
    audit(
        session,
        ctx,
        "member.invite",
        target_type="invite",
        target_id=invite.id,
        details={"email": invite.email, "role": body.role.value},
        request=request,
    )
    await session.commit()
    url = f"{get_settings().app_url}/invite?token={token}"
    background.add_task(
        send_email,
        [invite.email],
        f"You're invited to {ctx.org.name} on HoneyNest",
        f"{ctx.user.email} invited you to join {ctx.org.name}.\n\nAccept: {url}\n",
    )
    return InviteOut(
        id=invite.id,
        email=invite.email,
        role=invite.role,
        expires_at=invite.expires_at,
        accept_url=url,
    )


@router.patch("/members/{user_id}", response_model=MemberOut)
async def update_member_role(
    user_id: uuid.UUID,
    body: RoleUpdateIn,
    ctx: OwnerDep,
    session: SessionDep,
    request: Request,
) -> MemberOut:
    m = (
        await session.execute(scoped(Membership, ctx).where(Membership.user_id == user_id))
    ).scalar_one_or_none()
    if m is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    if m.role == Role.owner and body.role != Role.owner:
        await _ensure_not_last_owner(session, ctx.org_id)
    old = m.role
    m.role = body.role
    email = (await session.execute(select(User.email).where(User.id == user_id))).scalar_one()
    audit(
        session,
        ctx,
        "member.role_change",
        target_type="user",
        target_id=user_id,
        details={"email": email, "from": old.value, "to": body.role.value},
        request=request,
    )
    await session.commit()
    return MemberOut(user_id=user_id, email=email, role=m.role, joined_at=m.created_at)


@router.delete("/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_member(
    user_id: uuid.UUID, ctx: OwnerDep, session: SessionDep, request: Request
) -> Response:
    m = (
        await session.execute(scoped(Membership, ctx).where(Membership.user_id == user_id))
    ).scalar_one_or_none()
    if m is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")
    if m.role == Role.owner:
        await _ensure_not_last_owner(session, ctx.org_id)
    audit(session, ctx, "member.remove", target_type="user", target_id=user_id, request=request)
    await session.delete(m)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _ensure_not_last_owner(session: SessionDep, org_id: uuid.UUID) -> None:
    owners = (
        await session.execute(
            select(func.count())
            .select_from(Membership)
            .where(Membership.org_id == org_id, Membership.role == Role.owner)
        )
    ).scalar_one()
    if owners <= 1:
        raise HTTPException(status.HTTP_409_CONFLICT, "An organization needs at least one owner")


@router.get("/audit", response_model=Page[AuditOut])
async def list_audit(
    ctx: AdminDep,
    session: SessionDep,
    before_id: int | None = Query(default=None, ge=1),
    limit: int = Query(default=50, ge=1, le=200),
) -> Page[AuditOut]:
    q = scoped(AuditLog, ctx).order_by(AuditLog.id.desc()).limit(limit + 1)
    if before_id:
        q = q.where(AuditLog.id < before_id)
    rows = list((await session.execute(q)).scalars())
    nxt = str(rows[limit - 1].id) if len(rows) > limit else None
    return Page[AuditOut](items=[AuditOut.model_validate(r) for r in rows[:limit]], next_cursor=nxt)


@invites_router.post("/accept", response_model=OrgOut)
async def accept_invite(
    body: AcceptInviteIn, ctx: AuthDep, session: SessionDep, request: Request
) -> OrgOut:
    invite = (
        await session.execute(
            select(Invite).where(Invite.token_hash == sha256_hex(body.token)).with_for_update()
        )
    ).scalar_one_or_none()
    now: datetime = utcnow()
    if invite is None or invite.accepted_at is not None or invite.expires_at <= now:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid or expired invite")
    # The invite is bound to an email address; the accepting account must own (and have
    # verified) that address, otherwise a leaked link would let anyone join the tenant.
    if invite.email != ctx.user.email or not ctx.user.email_verified:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Sign in with the invited, verified email address to accept"
        )
    session.add(Membership(user_id=ctx.user_id, org_id=invite.org_id, role=invite.role))
    invite.accepted_at = now
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Already a member") from None
    session.add(
        AuditLog(
            org_id=invite.org_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.user.email,
            action="member.join",
            target_type="user",
            target_id=str(ctx.user_id),
            details={"role": invite.role.value},
            ip=request.client.host if request.client else None,
        )
    )
    await session.commit()
    org = (await session.execute(select(Org).where(Org.id == invite.org_id))).scalar_one()
    return OrgOut.model_validate(org)
