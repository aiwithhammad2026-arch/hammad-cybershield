from __future__ import annotations

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLog, Project, RateLimit, Report, Scan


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


async def scrub_audit_personal_data_for_user(
    db: AsyncSession, *, user_id: str, email: str, name: str
) -> None:
    """Scrub PII from audit rows tied to the user or their email/name.

    - Clears ip for all rows owned by user_id.
    - Clears ip and redacts target for rows whose target equals the user's email
      (case-insensitive), including rows with user_id NULL (e.g. failed login for that email).
    - Redacts target for user-owned rows whose target contains the email or name.
    - Redacts target for any row whose target contains the email (defensive).
    Rows/actions/timestamps are kept.
    """
    email_norm = email.strip().lower()
    name_norm = name.strip().lower()

    # Clear IP for all rows owned by this user.
    await db.execute(update(AuditLog).where(AuditLog.user_id == user_id).values(ip=None))

    # Scrub rows whose target is exactly this email (any user_id, including NULL).
    await db.execute(
        update(AuditLog)
        .where(func.lower(AuditLog.target) == email_norm)
        .values(ip=None, target="redacted")
    )

    # Scrub any remaining row whose target contains the email (defensive, any owner).
    await db.execute(
        update(AuditLog)
        .where(
            AuditLog.target.is_not(None),
            func.lower(AuditLog.target).contains(email_norm),
        )
        .values(ip=None, target="redacted")
    )

    # Scrub any user-owned row whose target contains the name.
    if name_norm:
        await db.execute(
            update(AuditLog)
            .where(
                AuditLog.user_id == user_id,
                AuditLog.target.is_not(None),
                func.lower(AuditLog.target).contains(name_norm),
            )
            .values(target="redacted")
        )


async def delete_rate_limits_for_email(db: AsyncSession, *, email: str) -> None:
    email_norm = email.strip().lower()
    await db.execute(delete(RateLimit).where(func.lower(RateLimit.key).contains(email_norm)))
