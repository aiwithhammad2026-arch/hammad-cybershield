from __future__ import annotations

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLog, Project, Report, Scan


async def user_has_active_scan(db: AsyncSession, *, user_id: str) -> bool:
    result = await db.execute(
        select(Scan.id)
        .join(Project, Project.id == Scan.project_id)
        .where(Project.owner_id == user_id, Scan.status.in_(["queued", "running"]))
        .limit(1)
    )
    return result.first() is not None


async def list_report_file_names_for_owner(db: AsyncSession, *, user_id: str) -> list[str]:
    result = await db.execute(
        select(Report.file_name)
        .join(Scan, Scan.id == Report.scan_id)
        .join(Project, Project.id == Scan.project_id)
        .where(Project.owner_id == user_id)
    )
    return [str(row[0]) for row in result.all()]


async def clear_audit_personal_data_for_user(db: AsyncSession, *, user_id: str) -> None:
    # AuditLog has ip column (no user_agent column). Clear PII from user's other audit rows.
    await db.execute(
        update(AuditLog)
        .where(AuditLog.user_id == user_id)
        .values(ip=None)
    )
