from __future__ import annotations

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Scan, utc_now_iso

STALE_HEARTBEAT_SECONDS = 180


async def create_scan(
    db: AsyncSession,
    *,
    project_id: str,
    path: str,
    authorized_at: str,
) -> Scan:
    scan = Scan(
        project_id=project_id,
        path=path,
        status="queued",
        progress=0,
        cancel_requested=0,
        authorized_at=authorized_at,
        created_at=utc_now_iso(),
    )
    db.add(scan)
    await db.flush()
    return scan


async def get_scan_by_id(db: AsyncSession, scan_id: str) -> Scan | None:
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    return result.scalar_one_or_none()


async def get_scan_by_id_for_owner(db: AsyncSession, *, scan_id: str, owner_id: str) -> Scan | None:
    from app.db.models import Project

    result = await db.execute(
        select(Scan)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.id == scan_id, Project.owner_id == owner_id)
    )
    return result.scalar_one_or_none()


async def claim_next_scan(db: AsyncSession) -> str | None:
    """Atomically claim one queued scan if fewer than 2 scans are running.

    The running-count limit is inside the UPDATE statement so it holds with
    multiple worker processes.
    """
    now = utc_now_iso()
    result = await db.execute(
        text(
            """
            UPDATE scans
            SET status = 'running', started_at = :now, heartbeat_at = :now
            WHERE id = (
                SELECT id FROM scans
                WHERE status = 'queued'
                ORDER BY created_at
                LIMIT 1
            )
              AND status = 'queued'
              AND (SELECT COUNT(*) FROM scans WHERE status = 'running') < 2
            RETURNING id
            """
        ),
        {"now": now},
    )
    row = result.first()
    return str(row[0]) if row else None


async def heartbeat_scan(db: AsyncSession, scan_id: str) -> bool:
    now = utc_now_iso()
    result = await db.execute(
        text(
            """
            UPDATE scans
            SET heartbeat_at = :now
            WHERE id = :id AND status = 'running'
            """
        ),
        {"now": now, "id": scan_id},
    )
    return bool(getattr(result, "rowcount", 0) or 0)


async def mark_stale_running_scans_failed(db: AsyncSession) -> int:
    now = utc_now_iso()
    # stale means old heartbeat
    result = await db.execute(
        text(
            """
            UPDATE scans
            SET status = 'failed',
                error_code = COALESCE(error_code, 'WORKER_TIMEOUT'),
                finished_at = :now
            WHERE status = 'running'
              AND (
                (
                  heartbeat_at IS NOT NULL
                  AND (julianday(:now) - julianday(heartbeat_at)) * 86400 > :stale_seconds
                )
                OR (
                  heartbeat_at IS NULL
                  AND started_at IS NOT NULL
                  AND (julianday(:now) - julianday(started_at)) * 86400 > :stale_seconds
                )
              )
            """
        ),
        {"now": now, "stale_seconds": STALE_HEARTBEAT_SECONDS},
    )
    return int(getattr(result, "rowcount", 0) or 0)


async def cancel_scan_if_queued(db: AsyncSession, *, scan_id: str, owner_id: str) -> Scan | None:
    now = utc_now_iso()
    result = await db.execute(
        text(
            """
            UPDATE scans
            SET status = 'cancelled', finished_at = :now, cancel_requested = 1
            WHERE id = :id
              AND status = 'queued'
              AND project_id IN (SELECT id FROM projects WHERE owner_id = :owner_id)
            RETURNING id
            """
        ),
        {"now": now, "id": scan_id, "owner_id": owner_id},
    )
    row = result.first()
    scan = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=owner_id)
    if scan is not None:
        await db.refresh(scan)
    if not row:
        return scan
    return scan


async def request_cancel_running(db: AsyncSession, *, scan_id: str, owner_id: str) -> Scan | None:
    result = await db.execute(
        text(
            """
            UPDATE scans
            SET cancel_requested = 1
            WHERE id = :id
              AND status = 'running'
              AND project_id IN (SELECT id FROM projects WHERE owner_id = :owner_id)
            RETURNING id
            """
        ),
        {"id": scan_id, "owner_id": owner_id},
    )
    row = result.first()
    scan = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=owner_id)
    if scan is not None:
        await db.refresh(scan)
    if not row:
        return scan
    return scan


async def finalize_scan_if_running(
    db: AsyncSession,
    *,
    scan_id: str,
    status: str,
    progress: int,
    error_code: str | None = None,
) -> bool:
    now = utc_now_iso()
    result = await db.execute(
        text(
            """
            UPDATE scans
            SET status = :status,
                progress = :progress,
                error_code = :error_code,
                finished_at = :now,
                heartbeat_at = :now
            WHERE id = :id AND status = 'running'
            """
        ),
        {
            "status": status,
            "progress": progress,
            "error_code": error_code,
            "now": now,
            "id": scan_id,
        },
    )
    return bool(getattr(result, "rowcount", 0) or 0)


async def get_scan_project_owner(db: AsyncSession, scan_id: str) -> tuple[str, str] | None:
    from app.db.models import Project

    result = await db.execute(
        select(Scan.project_id, Project.owner_id)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.id == scan_id)
    )
    row = result.first()
    if not row:
        return None
    return str(row[0]), str(row[1])


async def project_exists(db: AsyncSession, project_id: str) -> bool:
    from app.db.models import Project

    result = await db.execute(
        select(func.count()).select_from(Project).where(Project.id == project_id)
    )
    return int(result.scalar_one()) > 0
