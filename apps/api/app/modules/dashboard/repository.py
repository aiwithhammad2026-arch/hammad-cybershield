from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import AuditLog, Finding, FindingOccurrence, Project, Scan


async def get_dashboard_summary(db: AsyncSession, *, owner_id: str) -> dict[str, object]:
    # Projects owned by user (subquery base for scoping)
    project_ids = select(Project.id).where(Project.owner_id == owner_id)

    # Totals
    projects_count = int(
        (
            await db.execute(
                select(func.count()).select_from(Project).where(Project.owner_id == owner_id)
            )
        ).scalar_one()
    )

    scans_count = int(
        (
            await db.execute(
                select(func.count()).select_from(Scan).where(Scan.project_id.in_(project_ids))
            )
        ).scalar_one()
    )

    open_findings_count = int(
        (
            await db.execute(
                select(func.count())
                .select_from(Finding)
                .join(Project, Project.id == Finding.project_id)
                .where(Project.owner_id == owner_id, Finding.status == "open")
            )
        ).scalar_one()
    )

    resolved_count = int(
        (
            await db.execute(
                select(func.count())
                .select_from(Finding)
                .join(Project, Project.id == Finding.project_id)
                .where(Project.owner_id == owner_id, Finding.status == "resolved")
            )
        ).scalar_one()
    )

    # Severity counts for OPEN findings only
    severity_rows = (
        await db.execute(
            select(Finding.severity, func.count())
            .join(Project, Project.id == Finding.project_id)
            .where(Project.owner_id == owner_id, Finding.status == "open")
            .group_by(Finding.severity)
        )
    ).all()
    severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for sev, count in severity_rows:
        if sev in severity:
            severity[str(sev)] = int(count)

    # Recent scans (max 5) with project name and findings seen count
    recent_scan_rows = (
        await db.execute(
            select(
                Scan.id,
                Scan.project_id,
                Project.name.label("project_name"),
                Scan.status,
                Scan.created_at,
                Scan.finished_at,
                func.count(FindingOccurrence.finding_id).label("findings_count"),
            )
            .join(Project, Project.id == Scan.project_id)
            .outerjoin(FindingOccurrence, FindingOccurrence.scan_id == Scan.id)
            .where(Project.owner_id == owner_id)
            .group_by(
                Scan.id,
                Scan.project_id,
                Project.name,
                Scan.status,
                Scan.created_at,
                Scan.finished_at,
            )
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .limit(5)
        )
    ).all()
    recent_scans = [
        {
            "id": r.id,
            "project_id": r.project_id,
            "project_name": r.project_name,
            "status": r.status,
            "created_at": r.created_at,
            "finished_at": r.finished_at,
            "findings_count": int(r.findings_count or 0),
        }
        for r in recent_scan_rows
    ]

    # Projects summary
    last_scan_sub = (
        select(
            Scan.project_id,
            Scan.status.label("last_scan_status"),
            Scan.created_at.label("last_scan_at"),
            func.row_number()
            .over(
                partition_by=Scan.project_id,
                order_by=(Scan.created_at.desc(), Scan.id.desc()),
            )
            .label("rn"),
        )
        .join(Project, Project.id == Scan.project_id)
        .where(Project.owner_id == owner_id)
        .subquery()
    )
    last_scan = (
        select(
            last_scan_sub.c.project_id,
            last_scan_sub.c.last_scan_status,
            last_scan_sub.c.last_scan_at,
        )
        .where(last_scan_sub.c.rn == 1)
        .subquery()
    )
    open_counts = (
        select(Finding.project_id, func.count().label("open_findings"))
        .join(Project, Project.id == Finding.project_id)
        .where(Project.owner_id == owner_id, Finding.status == "open")
        .group_by(Finding.project_id)
        .subquery()
    )
    project_rows = (
        await db.execute(
            select(
                Project.id,
                Project.name,
                Project.domain,
                func.coalesce(open_counts.c.open_findings, 0).label("open_findings"),
                last_scan.c.last_scan_status,
                last_scan.c.last_scan_at,
            )
            .outerjoin(open_counts, open_counts.c.project_id == Project.id)
            .outerjoin(last_scan, last_scan.c.project_id == Project.id)
            .where(Project.owner_id == owner_id)
            .order_by(Project.created_at.desc(), Project.id.desc())
        )
    ).all()
    projects = [
        {
            "id": r.id,
            "name": r.name,
            "domain": r.domain,
            "open_findings": int(r.open_findings or 0),
            "last_scan_status": r.last_scan_status,
            "last_scan_at": r.last_scan_at,
        }
        for r in project_rows
    ]

    # Events: user's own recent finding status changes and scan completions only (max 10).
    # Finding status changes from audit logs (scoped to this user).
    audit_rows = (
        await db.execute(
            select(AuditLog.action, AuditLog.target, AuditLog.created_at)
            .where(AuditLog.user_id == owner_id, AuditLog.action == "finding.status_change")
            .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
            .limit(10)
        )
    ).all()
    events: list[dict[str, object]] = []
    for a in audit_rows:
        target = a.target or ""
        # target format: finding_id:old->new
        finding_id = target.split(":", 1)[0] if target else None
        detail = target.split(":", 1)[1] if ":" in target else ""
        events.append(
            {
                "type": "finding_status_change",
                "at": a.created_at,
                "message": f"Finding status changed ({detail})"
                if detail
                else "Finding status changed",
                "project_id": None,
                "finding_id": finding_id or None,
                "scan_id": None,
            }
        )

    scan_rows = (
        await db.execute(
            select(
                Scan.id,
                Scan.project_id,
                Project.name.label("project_name"),
                Scan.finished_at,
                Scan.status,
            )
            .join(Project, Project.id == Scan.project_id)
            .where(
                Project.owner_id == owner_id,
                Scan.status == "completed",
                Scan.finished_at.is_not(None),
            )
            .order_by(Scan.finished_at.desc(), Scan.id.desc())
            .limit(10)
        )
    ).all()
    for s in scan_rows:
        events.append(
            {
                "type": "scan_completed",
                "at": s.finished_at,
                "message": f"Scan completed for {s.project_name}",
                "project_id": s.project_id,
                "finding_id": None,
                "scan_id": s.id,
            }
        )

    # Merge and keep newest 10. All events have 'at' as ISO string or None.
    events = [e for e in events if e.get("at")]
    events.sort(key=lambda e: str(e["at"]), reverse=True)
    events = events[:10]

    # Trend: findings seen per scan for the last 14 completed scans.
    trend_rows = (
        await db.execute(
            select(
                Scan.id.label("scan_id"),
                Scan.project_id,
                Project.name.label("project_name"),
                Scan.finished_at,
                func.count(FindingOccurrence.finding_id).label("findings_seen"),
            )
            .join(Project, Project.id == Scan.project_id)
            .outerjoin(FindingOccurrence, FindingOccurrence.scan_id == Scan.id)
            .where(
                Project.owner_id == owner_id,
                Scan.status == "completed",
                Scan.finished_at.is_not(None),
            )
            .group_by(Scan.id, Scan.project_id, Project.name, Scan.finished_at)
            .order_by(Scan.finished_at.desc(), Scan.id.desc())
            .limit(14)
        )
    ).all()
    # Return chronological (oldest->newest) for charting; empty if no data.
    trend = [
        {
            "scan_id": r.scan_id,
            "project_id": r.project_id,
            "project_name": r.project_name,
            "finished_at": r.finished_at,
            "findings_seen": int(r.findings_seen or 0),
        }
        for r in reversed(trend_rows)
    ]

    return {
        "totals": {
            "projects": projects_count,
            "scans": scans_count,
            "findings": open_findings_count,
        },
        "open_critical": severity["critical"],
        "open_high": severity["high"],
        "resolved": resolved_count,
        "severity": severity,
        "recent_scans": recent_scans,
        "projects": projects,
        "events": events,
        "trend": trend,
    }
