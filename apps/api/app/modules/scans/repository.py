from __future__ import annotations

from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Finding, FindingOccurrence, Scan, ScanCheck, utc_now_iso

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
    _row = result.first()
    scan = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=owner_id)
    if scan is not None:
        await db.refresh(scan)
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
    _row = result.first()
    scan = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=owner_id)
    if scan is not None:
        await db.refresh(scan)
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


# --- Stage 6.3b helpers ---


async def get_scan_with_project(db: AsyncSession, scan_id: str) -> tuple[Scan, Any] | None:
    from app.db.models import Project

    result = await db.execute(
        select(Scan, Project).join(Project, Project.id == Scan.project_id).where(Scan.id == scan_id)
    )
    row = result.first()
    if not row:
        return None
    return row[0], row[1]


async def is_scan_cancel_requested(db: AsyncSession, scan_id: str) -> bool:
    result = await db.execute(select(Scan.cancel_requested, Scan.status).where(Scan.id == scan_id))
    row = result.first()
    if not row:
        return True
    return bool(row[0]) or str(row[1]) != "running"


async def update_scan_progress_if_running(db: AsyncSession, *, scan_id: str, progress: int) -> bool:
    now = utc_now_iso()
    result = await db.execute(
        text(
            """
            UPDATE scans
            SET progress = :progress, heartbeat_at = :now
            WHERE id = :id AND status = 'running'
            """
        ),
        {"progress": progress, "now": now, "id": scan_id},
    )
    return bool(getattr(result, "rowcount", 0) or 0)


async def upsert_scan_check(db: AsyncSession, *, scan_id: str, check_id: str, outcome: str) -> None:
    existing = await db.execute(
        select(ScanCheck).where(ScanCheck.scan_id == scan_id, ScanCheck.check_id == check_id)
    )
    row = existing.scalar_one_or_none()
    if row is None:
        db.add(ScanCheck(scan_id=scan_id, check_id=check_id, outcome=outcome))
    else:
        row.outcome = outcome
    await db.flush()


async def list_scan_checks(db: AsyncSession, scan_id: str) -> list[ScanCheck]:
    result = await db.execute(
        select(ScanCheck).where(ScanCheck.scan_id == scan_id).order_by(ScanCheck.check_id.asc())
    )
    return list(result.scalars().all())


async def record_finding(
    db: AsyncSession,
    *,
    project_id: str,
    scan_id: str,
    check_id: str,
    endpoint: str,
    subject: str,
    category: str,
    severity: str,
    confidence: str,
    evidence: str,
) -> tuple[Finding, bool, bool]:
    """Return (finding, created, reopened)."""
    now = utc_now_iso()
    result = await db.execute(
        select(Finding).where(
            Finding.project_id == project_id,
            Finding.check_id == check_id,
            Finding.endpoint == endpoint,
            Finding.subject == subject,
        )
    )
    finding = result.scalar_one_or_none()
    created = False
    reopened = False
    if finding is None:
        finding = Finding(
            project_id=project_id,
            check_id=check_id,
            endpoint=endpoint,
            subject=subject,
            category=category,
            severity=severity,
            confidence=confidence,
            status="open",
            status_reason=None,
            first_seen_at=now,
            last_seen_at=now,
        )
        db.add(finding)
        await db.flush()
        created = True
    else:
        finding.last_seen_at = now
        finding.severity = severity
        finding.confidence = confidence
        finding.category = category
        # Reopen only resolved findings. false_positive/accepted_risk stay (occurrence recorded).
        if finding.status == "resolved":
            finding.status = "open"
            finding.status_reason = None
            reopened = True
        await db.flush()

    occ = await db.execute(
        select(FindingOccurrence).where(
            FindingOccurrence.finding_id == finding.id,
            FindingOccurrence.scan_id == scan_id,
        )
    )
    occ_row = occ.scalar_one_or_none()
    if occ_row is None:
        db.add(FindingOccurrence(finding_id=finding.id, scan_id=scan_id, evidence=evidence))
    else:
        occ_row.evidence = evidence
    await db.flush()
    return finding, created, reopened


async def resolve_findings_for_successful_check(
    db: AsyncSession,
    *,
    project_id: str,
    check_id: str,
    endpoint: str,
    seen_subjects: set[str],
) -> None:
    """Resolve open findings for same project+check+endpoint not seen in this check run."""
    result = await db.execute(
        select(Finding).where(
            Finding.project_id == project_id,
            Finding.check_id == check_id,
            Finding.endpoint == endpoint,
            Finding.status == "open",
        )
    )
    for finding in result.scalars().all():
        if finding.subject not in seen_subjects:
            finding.status = "resolved"
            finding.status_reason = "not_observed"
    await db.flush()


async def list_scan_findings(
    db: AsyncSession, *, scan_id: str, project_id: str
) -> list[dict[str, object]]:
    # Return findings that have occurrences for this scan.
    from sqlalchemy import case

    from app.scanner.checks import remediation_for_check

    severity_rank = case(
        (Finding.severity == "critical", 0),
        (Finding.severity == "high", 1),
        (Finding.severity == "medium", 2),
        (Finding.severity == "low", 3),
        (Finding.severity == "info", 4),
        else_=99,
    )
    result = await db.execute(
        select(Finding, FindingOccurrence.evidence)
        .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
        .where(FindingOccurrence.scan_id == scan_id, Finding.project_id == project_id)
        .order_by(severity_rank.asc(), Finding.check_id.asc())
    )
    items: list[dict[str, object]] = []
    for finding, evidence in result.all():
        items.append(
            {
                "id": finding.id,
                "project_id": finding.project_id,
                "check_id": finding.check_id,
                "endpoint": finding.endpoint,
                "subject": finding.subject,
                "category": finding.category,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "status": finding.status,
                "first_seen_at": finding.first_seen_at,
                "last_seen_at": finding.last_seen_at,
                "evidence": evidence,
                "remediation": remediation_for_check(finding.check_id),
            }
        )
    return items
