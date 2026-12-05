from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.repository import create_audit_log
from app.modules.auth.service import require_current_session
from app.modules.findings import repository
from app.scanner.checks import remediation_for_check

_DISALLOWED_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}
MANUAL_TARGET_STATUSES = {"open", "false_positive", "accepted_risk"}
ALLOWED_TRANSITIONS = {
    ("open", "false_positive"),
    ("open", "accepted_risk"),
    ("false_positive", "open"),
    ("false_positive", "accepted_risk"),
    ("accepted_risk", "open"),
    ("accepted_risk", "false_positive"),
    ("resolved", "open"),
}


@dataclass
class ServiceError(Exception):
    status_code: int
    code: str
    message: str


def _client_ip(request: Request) -> str | None:
    host = request.client.host if request.client else None
    return host or None


def _clean_reason(reason: str | None) -> str | None:
    if reason is None:
        return None
    cleaned: list[str] = []
    for ch in reason:
        if unicodedata.category(ch) in _DISALLOWED_CATEGORIES:
            continue
        cleaned.append(ch)
    value = "".join(cleaned).strip()
    return value or None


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


async def update_finding_status(
    db: AsyncSession,
    *,
    request: Request,
    finding_id: str,
    status: str,
    reason: str | None,
) -> dict[str, object]:
    session = await require_current_session(db, request)

    if status not in {"open", "resolved", "false_positive", "accepted_risk"}:
        raise ServiceError(422, "VALIDATION_ERROR", "Invalid status.")
    if status == "resolved":
        raise ServiceError(422, "VALIDATION_ERROR", "Resolved status cannot be set manually.")

    cleaned_reason = _clean_reason(reason)
    if status in {"false_positive", "accepted_risk"}:
        if cleaned_reason is None or len(cleaned_reason) < 3 or len(cleaned_reason) > 500:
            raise ServiceError(
                422,
                "VALIDATION_ERROR",
                "Reason is required (3 to 500 characters) for false_positive or accepted_risk.",
            )
    else:
        # open: optional
        if cleaned_reason is not None and len(cleaned_reason) > 500:
            raise ServiceError(422, "VALIDATION_ERROR", "Reason must be at most 500 characters.")

    finding = await repository.get_finding_by_id_for_owner(
        db, finding_id=finding_id, owner_id=session.user.id
    )
    if finding is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")

    old_status = str(finding.status)
    if status == old_status:
        # No-op: 200 with no audit entry.
        occurrences = await repository.list_finding_occurrences(db, finding_id=finding.id)
        data = _finding_to_response(finding)
        data["evidence"] = occurrences[0]["evidence"] if occurrences else None
        data["remediation"] = remediation_for_check(finding.check_id)
        data["occurrences"] = occurrences
        return data

    if (old_status, status) not in ALLOWED_TRANSITIONS:
        raise ServiceError(
            422,
            "VALIDATION_ERROR",
            f"Status transition from '{old_status}' to '{status}' is not allowed.",
        )

    new_reason = cleaned_reason if status in {"false_positive", "accepted_risk"} else None
    changed = await repository.guarded_update_finding_status(
        db,
        finding_id=finding.id,
        old_status=old_status,
        new_status=status,
        status_reason=new_reason,
    )
    if not changed:
        await db.rollback()
        raise ServiceError(409, "CONFLICT", "Finding status changed; refresh and retry.")

    await create_audit_log(
        db,
        user_id=session.user.id,
        action="finding.status_change",
        target=f"{finding.id}:{old_status}->{status}",
        ip=_client_ip(request),
    )
    await db.commit()

    refreshed = await repository.get_finding_by_id_for_owner(
        db, finding_id=finding_id, owner_id=session.user.id
    )
    if refreshed is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    occurrences = await repository.list_finding_occurrences(db, finding_id=refreshed.id)
    data = _finding_to_response(refreshed)
    data["evidence"] = occurrences[0]["evidence"] if occurrences else None
    data["remediation"] = remediation_for_check(refreshed.check_id)
    data["occurrences"] = occurrences
    return data
