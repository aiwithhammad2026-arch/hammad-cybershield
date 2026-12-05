from __future__ import annotations

import json
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Notification, utc_now_iso


def _payload_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


async def list_notifications(
    db: AsyncSession,
    *,
    user_id: str,
    unread_only: bool,
    page: int,
    page_size: int,
) -> tuple[list[Notification], int, int]:
    stmt = select(Notification).where(Notification.user_id == user_id)
    count_stmt = (
        select(func.count()).select_from(Notification).where(Notification.user_id == user_id)
    )
    unread_stmt = (
        select(func.count())
        .select_from(Notification)
        .where(Notification.user_id == user_id, Notification.read_at.is_(None))
    )
    if unread_only:
        stmt = stmt.where(Notification.read_at.is_(None))
        count_stmt = count_stmt.where(Notification.read_at.is_(None))

    stmt = stmt.order_by(Notification.created_at.desc(), Notification.id.desc())
    total = int((await db.execute(count_stmt)).scalar_one())
    unread_count = int((await db.execute(unread_stmt)).scalar_one())
    offset = (page - 1) * page_size
    rows = list((await db.execute(stmt.offset(offset).limit(page_size))).scalars().all())
    return rows, total, unread_count


async def get_unread_count(db: AsyncSession, *, user_id: str) -> int:
    result = await db.execute(
        select(func.count())
        .select_from(Notification)
        .where(Notification.user_id == user_id, Notification.read_at.is_(None))
    )
    return int(result.scalar_one())


async def get_notification_for_user(
    db: AsyncSession, *, notification_id: str, user_id: str
) -> Notification | None:
    result = await db.execute(
        select(Notification).where(
            Notification.id == notification_id, Notification.user_id == user_id
        )
    )
    return result.scalar_one_or_none()


async def mark_notification_read(
    db: AsyncSession, *, notification: Notification
) -> Notification:
    if notification.read_at is None:
        notification.read_at = utc_now_iso()
        await db.flush()
    return notification


async def mark_all_read(db: AsyncSession, *, user_id: str) -> int:
    now = utc_now_iso()
    result = await db.execute(
        update(Notification)
        .where(Notification.user_id == user_id, Notification.read_at.is_(None))
        .values(read_at=now)
    )
    await db.flush()
    return int(getattr(result, "rowcount", 0) or 0)


async def notification_exists_for_scan_type(
    db: AsyncSession, *, user_id: str, scan_id: str, ntype: str
) -> bool:
    # Guard without schema change: scan_id is a UUID we generate.
    pattern = f'%"scan_id":"{scan_id}"%'
    result = await db.execute(
        select(Notification.id)
        .where(
            Notification.user_id == user_id,
            Notification.type == ntype,
            Notification.payload.like(pattern),
        )
        .limit(1)
    )
    return result.first() is not None


async def create_notification_if_absent(
    db: AsyncSession,
    *,
    user_id: str,
    ntype: str,
    payload: dict[str, Any],
) -> Notification | None:
    scan_id = str(payload.get("scan_id", ""))
    if scan_id and await notification_exists_for_scan_type(
        db, user_id=user_id, scan_id=scan_id, ntype=ntype
    ):
        return None
    row = Notification(
        user_id=user_id,
        type=ntype,
        payload=_payload_json(payload),
        read_at=None,
        created_at=utc_now_iso(),
    )
    db.add(row)
    await db.flush()
    return row
