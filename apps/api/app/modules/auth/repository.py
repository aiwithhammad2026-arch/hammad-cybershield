from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.db.models import AuditLog, PasswordReset, Session, User


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


async def count_users(db: AsyncSession) -> int:
    result = await db.execute(select(func.count()).select_from(User))
    return int(result.scalar_one())


async def get_user_by_email(db: AsyncSession, email: str) -> User | None:
    result = await db.execute(select(User).where(func.lower(User.email) == email.lower()))
    return result.scalar_one_or_none()


async def get_user_by_id(db: AsyncSession, user_id: str) -> User | None:
    return await db.get(User, user_id)


async def create_user(
    db: AsyncSession,
    *,
    email: str,
    name: str,
    password_hash: str,
    terms_accepted_at: str,
) -> User:
    user = User(
        email=email,
        name=name,
        password_hash=password_hash,
        terms_accepted_at=terms_accepted_at,
        created_at=utc_now_iso(),
    )
    db.add(user)
    await db.flush()
    return user


async def create_session(
    db: AsyncSession,
    *,
    user_id: str,
    token_hash: str,
    csrf_token: str,
    user_agent: str | None,
    expires_at: str,
) -> Session:
    now = utc_now_iso()
    session = Session(
        user_id=user_id,
        token_hash=token_hash,
        csrf_token=csrf_token,
        user_agent=user_agent,
        created_at=now,
        last_seen_at=now,
        expires_at=expires_at,
    )
    db.add(session)
    await db.flush()
    return session


async def get_session_by_token_hash(db: AsyncSession, token_hash: str) -> Session | None:
    result = await db.execute(
        select(Session).options(selectinload(Session.user)).where(Session.token_hash == token_hash)
    )
    return result.scalar_one_or_none()


async def delete_session_by_id(db: AsyncSession, session_id: str) -> bool:
    result = await db.execute(delete(Session).where(Session.id == session_id))
    rowcount = getattr(result, "rowcount", 0) or 0
    return rowcount > 0


async def delete_sessions_for_user(db: AsyncSession, user_id: str) -> None:
    await db.execute(delete(Session).where(Session.user_id == user_id))


async def delete_other_sessions_for_user(
    db: AsyncSession, user_id: str, current_session_id: str
) -> None:
    await db.execute(
        delete(Session).where(Session.user_id == user_id, Session.id != current_session_id)
    )


async def list_sessions_for_user(db: AsyncSession, user_id: str) -> list[Session]:
    result = await db.execute(
        select(Session).where(Session.user_id == user_id).order_by(Session.created_at.desc())
    )
    return list(result.scalars().all())


async def update_session_last_seen(db: AsyncSession, session_id: str, last_seen_at: str) -> None:
    await db.execute(
        update(Session).where(Session.id == session_id).values(last_seen_at=last_seen_at)
    )


async def create_password_reset(
    db: AsyncSession, *, user_id: str, token_hash: str, expires_at: str
) -> PasswordReset:
    row = PasswordReset(user_id=user_id, token_hash=token_hash, expires_at=expires_at, used_at=None)
    db.add(row)
    await db.flush()
    return row


async def get_password_reset_by_hash(db: AsyncSession, token_hash: str) -> PasswordReset | None:
    result = await db.execute(select(PasswordReset).where(PasswordReset.token_hash == token_hash))
    return result.scalar_one_or_none()


async def mark_password_reset_used(db: AsyncSession, reset_id: str, used_at: str) -> None:
    await db.execute(
        update(PasswordReset).where(PasswordReset.id == reset_id).values(used_at=used_at)
    )


async def claim_password_reset(db: AsyncSession, *, reset_id: str, now_iso: str) -> bool:
    result = await db.execute(
        update(PasswordReset)
        .where(
            PasswordReset.id == reset_id,
            PasswordReset.used_at.is_(None),
            PasswordReset.expires_at > now_iso,
        )
        .values(used_at=now_iso)
    )
    rowcount = getattr(result, "rowcount", 0) or 0
    return rowcount > 0


async def invalidate_unused_password_resets_for_user(
    db: AsyncSession, *, user_id: str, now_iso: str, exclude_reset_id: str | None = None
) -> None:
    stmt = update(PasswordReset).where(
        PasswordReset.user_id == user_id,
        PasswordReset.used_at.is_(None),
    )
    if exclude_reset_id is not None:
        stmt = stmt.where(PasswordReset.id != exclude_reset_id)
    await db.execute(stmt.values(used_at=now_iso))


async def create_audit_log(
    db: AsyncSession,
    *,
    user_id: str | None,
    action: str,
    target: str | None,
    ip: str | None,
) -> None:
    db.add(
        AuditLog(
            user_id=user_id,
            action=action,
            target=target,
            ip=ip,
            created_at=utc_now_iso(),
        )
    )
    await db.flush()
