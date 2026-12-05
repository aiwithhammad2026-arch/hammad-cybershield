from __future__ import annotations

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.service import require_current_session
from app.modules.dashboard import repository


async def get_dashboard_summary(db: AsyncSession, *, request: Request) -> dict[str, object]:
    session = await require_current_session(db, request)
    return await repository.get_dashboard_summary(db, owner_id=session.user.id)
