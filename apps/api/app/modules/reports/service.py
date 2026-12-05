from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.rate_limit import hit_rate_limit
from app.db.models import utc_now_iso
from app.modules.auth.repository import create_audit_log
from app.modules.auth.service import require_current_session
from app.modules.reports import repository
from app.modules.reports.pdf import MAX_EVIDENCE_CHARS, build_report_pdf, safe_text
from app.modules.reports.storage import (
    delete_report_file,
    ensure_reports_dir,
    new_report_file_name,
    resolve_report_path,
    write_report_file,
)

REPORT_CREATE_LIMIT = 10
REPORT_CREATE_WINDOW_SECONDS = 3600
MAX_PDF_BYTES = 2_000_000

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ServiceError(Exception):
    status_code: int
    code: str
    message: str
    retry_after: int | None = None


def _client_ip(request: Request) -> str | None:
    host = request.client.host if request.client else None
    return host or None


def report_to_response(row: Any) -> dict[str, object]:
    return {
        "id": row.id,
        "scan_id": row.scan_id,
        "file_name": row.file_name,
        "created_at": row.created_at,
    }


def _strip_query_fragment(value: str) -> str:
    # Never include query strings or fragments in stored report snapshots.
    for sep in ("?", "#"):
        if sep in value:
            value = value.split(sep, 1)[0]
    return value


def _snapshot_from_scan(
    *, scan: Any, project: Any, checks: list[Any], findings: list[dict[str, object]]
) -> dict[str, object]:
    capped_findings: list[dict[str, object]] = []
    for f in findings:
        item = dict(f)
        item["evidence"] = safe_text(item.get("evidence", ""), max_chars=MAX_EVIDENCE_CHARS)
        item["endpoint"] = safe_text(
            _strip_query_fragment(str(item.get("endpoint", ""))), max_chars=500
        )
        item["subject"] = safe_text(item.get("subject", ""), max_chars=500)
        item["remediation"] = safe_text(item.get("remediation", ""), max_chars=2000)
        item["title"] = safe_text(item.get("title", ""), max_chars=200)
        item["check_id"] = safe_text(item.get("check_id", ""), max_chars=30)
        item["category"] = safe_text(item.get("category", ""), max_chars=30)
        item["severity"] = safe_text(item.get("severity", ""), max_chars=20)
        item["confidence"] = safe_text(item.get("confidence", ""), max_chars=20)
        item["status"] = safe_text(item.get("status", ""), max_chars=30)
        capped_findings.append(item)
    return {
        "project": {
            "id": project.id,
            "name": safe_text(project.name, max_chars=200),
            "domain": safe_text(project.domain, max_chars=253),
        },
        "scan": {
            "id": scan.id,
            "path": safe_text(_strip_query_fragment(str(scan.path)), max_chars=512),
            "status": safe_text(scan.status, max_chars=30),
            "created_at": scan.created_at,
            "started_at": scan.started_at,
            "finished_at": scan.finished_at,
        },
        "checks": repository.normalize_checks(checks),
        "severity_counts": repository.severity_counts(capped_findings),
        "findings": capped_findings,
        "created_at": utc_now_iso(),
    }


async def create_report(db: AsyncSession, *, request: Request, scan_id: str) -> dict[str, object]:
    session = await require_current_session(db, request)
    user = session.user
    user_id = user.id
    settings = get_settings()

    rl = await hit_rate_limit(
        db,
        key=f"report_create:user:{user_id}",
        limit=REPORT_CREATE_LIMIT,
        window_seconds=REPORT_CREATE_WINDOW_SECONDS,
    )
    if not rl.allowed:
        await db.commit()
        raise ServiceError(
            429,
            "RATE_LIMITED",
            "Too many report requests. Try again later.",
            retry_after=rl.retry_after,
        )
    # commit rate-limit counter; do not hold a write transaction during PDF generation
    await db.commit()

    owned = await repository.get_scan_with_project_for_owner(db, scan_id=scan_id, owner_id=user.id)
    if owned is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    scan, project = owned
    if scan.status != "completed":
        raise ServiceError(409, "SCAN_NOT_COMPLETED", "Scan is not completed.")

    checks = await repository.list_scan_checks(db, scan_id=scan.id)
    findings = await repository.list_scan_findings_for_report(
        db, scan_id=scan.id, project_id=project.id
    )
    snapshot = _snapshot_from_scan(scan=scan, project=project, checks=checks, findings=findings)
    scan_id_value = scan.id
    # End read transaction before CPU/file work.
    await db.rollback()

    pdf_bytes = await asyncio.to_thread(build_report_pdf, snapshot)
    max_bytes = max(1, int(settings.report_max_bytes))
    if len(pdf_bytes) > max_bytes:
        raise ServiceError(413, "REQUEST_TOO_LARGE", "Report is too large.")

    reports_dir = ensure_reports_dir(settings.reports_path)
    file_name = new_report_file_name()
    try:
        write_report_file(reports_dir, file_name, pdf_bytes)
    except Exception as exc:
        logger.warning("report_file_write_failed err=%s", type(exc).__name__)
        raise ServiceError(500, "INTERNAL_ERROR", "Could not create report.") from exc

    try:
        row = await repository.create_report(
            db,
            scan_id=scan_id_value,
            file_name=file_name,
            snapshot=json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")),
            size_bytes=len(pdf_bytes),
            created_at=snapshot["created_at"],  # type: ignore[arg-type]
        )
        await create_audit_log(
            db,
            user_id=user_id,
            action="report.create",
            target=row.id,
            ip=_client_ip(request),
        )
        await db.commit()
    except Exception:
        await db.rollback()
        delete_report_file(reports_dir, file_name)
        raise

    await db.refresh(row)
    return report_to_response(row)


async def list_reports(
    db: AsyncSession,
    *,
    request: Request,
    project_id: str | None,
    sort: str | None,
    page: int,
    page_size: int,
) -> dict[str, object]:
    session = await require_current_session(db, request)
    rows, total = await repository.list_reports_for_owner(
        db,
        owner_id=session.user.id,
        project_id=project_id,
        sort=sort,
        page=page,
        page_size=page_size,
    )
    return {
        "items": [report_to_response(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


async def get_report(db: AsyncSession, *, request: Request, report_id: str) -> dict[str, object]:
    session = await require_current_session(db, request)
    row = await repository.get_report_for_owner(db, report_id=report_id, owner_id=session.user.id)
    if row is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    data = report_to_response(row)
    try:
        data["snapshot"] = json.loads(row.snapshot)
    except Exception:
        data["snapshot"] = None
    return data


async def get_report_file(
    db: AsyncSession, *, request: Request, report_id: str
) -> tuple[Path, str]:
    session = await require_current_session(db, request)
    row = await repository.get_report_for_owner(db, report_id=report_id, owner_id=session.user.id)
    if row is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    settings = get_settings()
    path = resolve_report_path(settings.reports_path, row.file_name)
    if path is None or not path.exists() or not path.is_file():
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    return path, row.file_name


async def delete_report(db: AsyncSession, *, request: Request, report_id: str) -> None:
    session = await require_current_session(db, request)
    row = await repository.get_report_for_owner(db, report_id=report_id, owner_id=session.user.id)
    if row is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    settings = get_settings()
    file_name = row.file_name
    report_id_value = row.id
    user_id = session.user.id
    await repository.delete_report(db, row)
    await create_audit_log(
        db,
        user_id=user_id,
        action="report.delete",
        target=report_id_value,
        ip=_client_ip(request),
    )
    await db.commit()
    # Remove file after DB commit; orphan cleanup handles misses.
    delete_report_file(settings.reports_path, file_name)
