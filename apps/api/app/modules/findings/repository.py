from __future__ import annotations

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Finding, FindingOccurrence, Project, Scan

SEVERITY_RANK = case(
    (Finding.severity == "critical", 0),
    (Finding.severity == "high", 1),
    (Finding.severity == "medium", 2),
    (Finding.severity == "low", 3),
    (Finding.severity == "info", 4),
    else_=99,
)


async def list_findings(
    db: AsyncSession,
    *,
    owner_id: str,
    project_id: str | None,
    severity: str | None,
    status: str | None,
    category: str | None,
    check_id: str | None,
    sort: str,
    page: int,
    page_size: int,
) -> tuple[list[Finding], int]:
    stmt = (
        select(Finding)
        .join(Project, Project.id == Finding.project_id)
        .where(Project.owner_id == owner_id)
    )
    count_stmt = (
        select(func.count())
        .select_from(Finding)
        .join(Project, Project.id == Finding.project_id)
        .where(Project.owner_id == owner_id)
    )

    if project_id:
        stmt = stmt.where(Finding.project_id == project_id)
        count_stmt = count_stmt.where(Finding.project_id == project_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
        count_stmt = count_stmt.where(Finding.severity == severity)
    if status:
        stmt = stmt.where(Finding.status == status)
        count_stmt = count_stmt.where(Finding.status == status)
    if category:
        stmt = stmt.where(Finding.category == category)
        count_stmt = count_stmt.where(Finding.category == category)
    if check_id:
        stmt = stmt.where(Finding.check_id == check_id)
        count_stmt = count_stmt.where(Finding.check_id == check_id)

    sort_map = {
        # "-" means "most severe / newest first" (matches -last_seen_at semantics).
        "severity": SEVERITY_RANK.desc(),
        "-severity": SEVERITY_RANK.asc(),
        "last_seen_at": Finding.last_seen_at.asc(),
        "-last_seen_at": Finding.last_seen_at.desc(),
        "first_seen_at": Finding.first_seen_at.asc(),
        "-first_seen_at": Finding.first_seen_at.desc(),
    }
    stmt = stmt.order_by(sort_map.get(sort, Finding.last_seen_at.desc()), Finding.id.desc())

    total = int((await db.execute(count_stmt)).scalar_one())
    offset = (page - 1) * page_size
    rows = list((await db.execute(stmt.offset(offset).limit(page_size))).scalars().all())
    return rows, total


async def get_finding_by_id_for_owner(
    db: AsyncSession, *, finding_id: str, owner_id: str
) -> Finding | None:
    result = await db.execute(
        select(Finding)
        .join(Project, Project.id == Finding.project_id)
        .where(Finding.id == finding_id, Project.owner_id == owner_id)
    )
    return result.scalar_one_or_none()


async def list_finding_occurrences(db: AsyncSession, *, finding_id: str) -> list[dict[str, object]]:
    result = await db.execute(
        select(
            FindingOccurrence,
            Scan.created_at.label("scan_created_at"),
            Scan.path.label("scan_path"),
        )
        .join(Scan, Scan.id == FindingOccurrence.scan_id)
        .where(FindingOccurrence.finding_id == finding_id)
        .order_by(Scan.created_at.desc(), FindingOccurrence.scan_id.desc())
    )
    items: list[dict[str, object]] = []
    for occ, scan_created_at, scan_path in result.all():
        items.append(
            {
                "scan_id": occ.scan_id,
                "scan_created_at": scan_created_at,
                "scan_path": scan_path,
                "evidence": occ.evidence,
            }
        )
    return items


async def guarded_update_finding_status(
    db: AsyncSession,
    *,
    finding_id: str,
    old_status: str,
    new_status: str,
    status_reason: str | None,
) -> bool:
    from sqlalchemy import update

    result = await db.execute(
        update(Finding)
        .where(Finding.id == finding_id, Finding.status == old_status)
        .values(status=new_status, status_reason=status_reason)
    )
    rowcount = int(getattr(result, "rowcount", 0) or 0)
    return rowcount == 1
