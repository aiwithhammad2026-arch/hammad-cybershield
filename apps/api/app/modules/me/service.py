from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.repository import create_audit_log
from app.modules.auth.service import require_current_session


@dataclass(frozen=True)
class ServiceError(Exception):
    status_code: int
    code: str
    message: str


def _client_ip(request: Request) -> str | None:
    host = request.client.host if request.client else None
    return host or None


def me_to_response(user: object) -> dict[str, object]:
    return {
        "id": user.id,  # type: ignore[attr-defined]
        "email": user.email,  # type: ignore[attr-defined]
        "name": user.name,  # type: ignore[attr-defined]
        "theme": user.theme,  # type: ignore[attr-defined]
        "notify_scan": bool(user.notify_scan),  # type: ignore[attr-defined]
        "notify_findings": bool(user.notify_findings),  # type: ignore[attr-defined]
    }


async def update_me(
    db: AsyncSession,
    *,
    request: Request,
    name: str | None,
    theme: str | None,
    notify_scan: bool | None,
    notify_findings: bool | None,
) -> dict[str, object]:
    session = await require_current_session(db, request)
    user = session.user

    changed = False

    if name is not None:
        cleaned = name.strip()
        if not cleaned:
            raise ServiceError(422, "VALIDATION_ERROR", "Name cannot be empty.")
        if len(cleaned) > 100:
            raise ServiceError(422, "VALIDATION_ERROR", "Name is too long.")
        if cleaned != user.name:
            user.name = cleaned
            changed = True

    if theme is not None and theme != user.theme:
        user.theme = theme
        changed = True

    if notify_scan is not None:
        value = 1 if notify_scan else 0
        if value != int(user.notify_scan):
            user.notify_scan = value
            changed = True

    if notify_findings is not None:
        value = 1 if notify_findings else 0
        if value != int(user.notify_findings):
            user.notify_findings = value
            changed = True

    if changed:
        await create_audit_log(
            db,
            user_id=user.id,
            action="me.update",
            target=user.id,
            ip=_client_ip(request),
        )
        await db.commit()
        await db.refresh(user)

    return me_to_response(user)
