from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any

from fastapi import Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.modules.auth.service import require_current_session
from app.modules.notifications import repository

logger = logging.getLogger(__name__)


class ScanNotificationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str
    project_id: str
    status: str | None = None
    new_findings_count: int = Field(default=0, ge=0)
    critical_count: int = Field(default=0, ge=0)
    high_count: int = Field(default=0, ge=0)


@dataclass(frozen=True)
class ServiceError(Exception):
    status_code: int
    code: str
    message: str


def _payload_dict(row_payload: str) -> dict[str, object]:
    try:
        data = json.loads(row_payload)
    except Exception:
        return {}
    if isinstance(data, dict):
        return data
    return {}


def notification_to_response(row: Any) -> dict[str, object]:
    return {
        "id": row.id,
        "type": row.type,
        "payload": _payload_dict(row.payload),
        "read_at": row.read_at,
        "created_at": row.created_at,
    }


async def list_notifications(
    db: AsyncSession,
    *,
    request: Request,
    unread_only: bool,
    page: int,
    page_size: int,
) -> dict[str, object]:
    session = await require_current_session(db, request)
    rows, total, unread_count = await repository.list_notifications(
        db,
        user_id=session.user.id,
        unread_only=unread_only,
        page=page,
        page_size=page_size,
    )
    return {
        "items": [notification_to_response(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "unread_count": unread_count,
    }


async def get_unread_count(db: AsyncSession, *, request: Request) -> dict[str, object]:
    session = await require_current_session(db, request)
    count = await repository.get_unread_count(db, user_id=session.user.id)
    return {"unread_count": count}


async def mark_read(
    db: AsyncSession,
    *,
    request: Request,
    notification_id: str,
    read: bool,
) -> dict[str, object]:
    session = await require_current_session(db, request)
    row = await repository.get_notification_for_user(
        db, notification_id=notification_id, user_id=session.user.id
    )
    if row is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    if read:
        await repository.mark_notification_read(db, notification=row)
    else:
        # idempotent: allow marking unread? schema has read: bool; simplest is to set read_at None
        if row.read_at is not None:
            row.read_at = None
            await db.flush()
    await db.commit()
    await db.refresh(row)
    return notification_to_response(row)


async def mark_all_read(db: AsyncSession, *, request: Request) -> None:
    session = await require_current_session(db, request)
    await repository.mark_all_read(db, user_id=session.user.id)
    await db.commit()


async def create_scan_notifications_best_effort(
    session_local: async_sessionmaker[AsyncSession],
    *,
    scan_id: str,
    project_id: str,
    owner_id: str,
    status: str,
    new_critical: int,
    new_high: int,
    reopened_critical: int,
    reopened_high: int,
) -> None:
    """Best-effort, own transaction. Never raises."""
    if status == "cancelled":
        return
    try:
        async with session_local() as db:
            from sqlalchemy import select

            from app.db.models import User

            user = (await db.execute(select(User).where(User.id == owner_id))).scalar_one_or_none()
            if user is None:
                await db.rollback()
                return

            created_any = False

            if status in {"completed", "failed"} and bool(user.notify_scan):
                ntype = "scan_completed" if status == "completed" else "scan_failed"
                payload = ScanNotificationPayload(
                    scan_id=scan_id,
                    project_id=project_id,
                    status=status,
                    new_findings_count=new_critical + new_high + reopened_critical + reopened_high,
                    critical_count=new_critical + reopened_critical,
                    high_count=new_high + reopened_high,
                ).model_dump()
                row = await repository.create_notification_if_absent(
                    db, user_id=owner_id, ntype=ntype, payload=payload
                )
                created_any = created_any or row is not None

            new_findings_count = new_critical + new_high + reopened_critical + reopened_high
            if status == "completed" and new_findings_count > 0 and bool(user.notify_findings):
                payload = ScanNotificationPayload(
                    scan_id=scan_id,
                    project_id=project_id,
                    status=status,
                    new_findings_count=new_findings_count,
                    critical_count=new_critical + reopened_critical,
                    high_count=new_high + reopened_high,
                ).model_dump()
                row = await repository.create_notification_if_absent(
                    db, user_id=owner_id, ntype="new_findings", payload=payload
                )
                created_any = created_any or row is not None

            if created_any:
                await db.commit()
            else:
                await db.rollback()
    except Exception:
        logger.warning("notification_create_failed scan_id=%s", scan_id, exc_info=True)
