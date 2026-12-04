from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.service import require_current_session
from app.modules.findings import repository
from app.scanner.checks import remediation_for_check


@dataclass
class ServiceError(Exception):
    status_code: int
    code: str
    message: str


def _finding_to_response(finding: Any) -> dict[str, object]:
    return {
        "id": finding.id,
        "project_id": finding.project_id,
        "check_id": finding.check_id,
        "endpoint": finding.endpoint,
        "subject": finding.subject,
        "category": finding.category,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "status": finding.status,
        "status_reason": finding.status_reason,
        "first_seen_at": finding.first_seen_at,
        "last_seen_at": finding.last_seen_at,
    }


async def list_findings(
    db: AsyncSession,
    *,
    request: Request,
    project_id: str | None,
    severity: str | None,
    status: str | None,
    category: str | None,
    check_id: str | None,
    sort: str,
    page: int,
    page_size: int,
) -> dict[str, object]:
    session = await require_current_session(db, request)
    rows, total = await repository.list_findings(
        db,
        owner_id=session.user.id,
        project_id=project_id,
        severity=severity,
        status=status,
        category=category,
        check_id=check_id,
        sort=sort,
        page=page,
        page_size=page_size,
    )
    return {
        "items": [_finding_to_response(f) for f in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


async def get_finding(db: AsyncSession, *, request: Request, finding_id: str) -> dict[str, object]:
    session = await require_current_session(db, request)
    finding = await repository.get_finding_by_id_for_owner(
        db, finding_id=finding_id, owner_id=session.user.id
    )
    if finding is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    occurrences = await repository.list_finding_occurrences(db, finding_id=finding.id)
    data = _finding_to_response(finding)
    data["evidence"] = occurrences[0]["evidence"] if occurrences else None
    data["remediation"] = remediation_for_check(finding.check_id)
    data["occurrences"] = occurrences
    return data
