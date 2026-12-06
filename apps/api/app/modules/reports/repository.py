from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Finding, Project, Report, Scan, ScanCheck
from app.scanner.checks import ALL_CHECK_IDS, remediation_for_check

CHECK_TITLES: dict[str, str] = {
    "TLS-001": "Certificate invalid or expired",
    "TLS-002": "Certificate expires within 30 days",
    "TLS-003": "HTTP does not redirect to HTTPS",
    "HDR-001": "HSTS header missing",
    "HDR-002": "X-Content-Type-Options missing",
    "HDR-003": "X-Frame-Options missing",
    "HDR-004": "CSP missing",
    "HDR-005": "Server version disclosed",
    "CKE-001": "Cookie missing Secure flag",
    "CKE-002": "Cookie missing HttpOnly flag",
    "CKE-003": "Cookie missing SameSite",
    "INF-001": "Server path disclosed",
    "INF-002": "security.txt missing",
}


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_%")


async def get_scan_for_owner(db: AsyncSession, *, scan_id: str, owner_id: str) -> Scan | None:
    result = await db.execute(
        select(Scan)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.id == scan_id, Project.owner_id == owner_id)
    )
    return result.scalar_one_or_none()


async def get_scan_with_project_for_owner(
    db: AsyncSession, *, scan_id: str, owner_id: str
) -> tuple[Scan, Project] | None:
    result = await db.execute(
        select(Scan, Project)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.id == scan_id, Project.owner_id == owner_id)
    )
    row = result.first()
    if row is None:
        return None
    return row[0], row[1]


async def list_scan_checks(db: AsyncSession, *, scan_id: str) -> list[ScanCheck]:
    result = await db.execute(
        select(ScanCheck).where(ScanCheck.scan_id == scan_id).order_by(ScanCheck.check_id.asc())
    )
    return list(result.scalars().all())


async def list_project_findings_for_report(
    db: AsyncSession, *, project_id: str
) -> list[Finding]:
    # Legacy helper (unused by snapshot path).
    result = await db.execute(select(Finding).where(Finding.project_id == project_id))
    return list(result.scalars().all())


async def list_scan_findings_for_report(
    db: AsyncSession, *, scan_id: str, project_id: str
) -> list[dict[str, object]]:
    from app.db.models import FindingOccurrence

    result = await db.execute(
        select(Finding, FindingOccurrence.evidence)
        .join(FindingOccurrence, FindingOccurrence.finding_id == Finding.id)
        .where(FindingOccurrence.scan_id == scan_id, Finding.project_id == project_id)
        .order_by(Finding.severity.asc(), Finding.check_id.asc(), Finding.id.asc())
    )
    rows: list[dict[str, object]] = []
    for finding, evidence in result.all():
        rows.append(
            {
                "id": finding.id,
                "check_id": finding.check_id,
                "title": CHECK_TITLES.get(finding.check_id, finding.check_id),
                "category": finding.category,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "status": finding.status,
                "endpoint": finding.endpoint,
                "subject": finding.subject,
                "remediation": remediation_for_check(finding.check_id),
                "evidence": evidence,
            }
        )
    return rows


def severity_counts(findings: list[dict[str, object]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = str(f.get("severity", ""))
        if sev in counts:
            counts[sev] += 1
    return counts


def normalize_checks(checks: list[ScanCheck]) -> list[dict[str, str]]:
    by_id = {c.check_id: c.outcome for c in checks}
    out: list[dict[str, str]] = []
    for check_id in ALL_CHECK_IDS:
        out.append({"check_id": check_id, "outcome": by_id.get(check_id, "skipped")})
    return out


async def create_report(
    db: AsyncSession,
    *,
    scan_id: str,
    file_name: str,
    snapshot: str,
    size_bytes: int,
    created_at: str,
) -> Report:
    row = Report(
        scan_id=scan_id,
        file_name=file_name,
        snapshot=snapshot,
        size_bytes=size_bytes,
        created_at=created_at,
    )
    db.add(row)
    await db.flush()
    return row


async def list_reports_for_owner(
    db: AsyncSession,
    *,
    owner_id: str,
    project_id: str | None,
    sort: str | None,
    page: int,
    page_size: int,
) -> tuple[list[Report], int]:
    stmt = (
        select(Report)
        .join(Scan, Scan.id == Report.scan_id)
        .join(Project, Project.id == Scan.project_id)
        .where(Project.owner_id == owner_id)
    )
    count_stmt = (
        select(func.count())
        .select_from(Report)
        .join(Scan, Scan.id == Report.scan_id)
        .join(Project, Project.id == Scan.project_id)
        .where(Project.owner_id == owner_id)
    )
    if project_id:
        stmt = stmt.where(Scan.project_id == project_id)
        count_stmt = count_stmt.where(Scan.project_id == project_id)

    order = Report.created_at.desc() if sort != "created_at" else Report.created_at.asc()
    stmt = stmt.order_by(order, Report.id.desc())
    total = int((await db.execute(count_stmt)).scalar_one())
    offset = (page - 1) * page_size
    rows = list((await db.execute(stmt.offset(offset).limit(page_size))).scalars().all())
    return rows, total


async def get_report_for_owner(db: AsyncSession, *, report_id: str, owner_id: str) -> Report | None:
    result = await db.execute(
        select(Report)
        .join(Scan, Scan.id == Report.scan_id)
        .join(Project, Project.id == Scan.project_id)
        .where(Report.id == report_id, Project.owner_id == owner_id)
    )
    return result.scalar_one_or_none()


async def delete_report(db: AsyncSession, report: Report) -> None:
    await db.delete(report)
    await db.flush()


async def list_report_file_names(db: AsyncSession) -> set[str]:
    result = await db.execute(select(Report.file_name))
    return {str(r[0]) for r in result.all()}


async def list_report_file_names_for_project(
    db: AsyncSession, *, project_id: str, owner_id: str
) -> list[str]:
    result = await db.execute(
        select(Report.file_name)
        .join(Scan, Scan.id == Report.scan_id)
        .join(Project, Project.id == Scan.project_id)
        .where(Scan.project_id == project_id, Project.owner_id == owner_id)
    )
    return [str(r[0]) for r in result.all()]
