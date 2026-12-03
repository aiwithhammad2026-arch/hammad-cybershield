from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rate_limit import hit_rate_limit
from app.db.models import Project, Scan, utc_now_iso
from app.modules.auth.repository import create_audit_log
from app.modules.auth.service import require_current_session
from app.modules.scans import repository
from app.modules.scans.repository import get_scan_by_id_for_owner

SCAN_START_LIMIT = 10
SCAN_START_WINDOW_SECONDS = 3600


@dataclass(frozen=True)
class ServiceError(Exception):
    status_code: int
    code: str
    message: str
    retry_after: int | None = None


def _client_ip(request: Request) -> str | None:
    host = request.client.host if request.client else None
    return host or None


def scan_to_response(scan: Scan) -> dict[str, object]:
    return {
        "id": scan.id,
        "project_id": scan.project_id,
        "path": scan.path,
        "status": scan.status,
        "progress": scan.progress,
        "cancel_requested": bool(scan.cancel_requested),
        "authorized_at": scan.authorized_at,
        "error_code": scan.error_code,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "heartbeat_at": scan.heartbeat_at,
    }


async def _get_owned_project(db: AsyncSession, *, project_id: str, owner_id: str) -> Project | None:
    from sqlalchemy import select

    result = await db.execute(
        select(Project).where(Project.id == project_id, Project.owner_id == owner_id)
    )
    return result.scalar_one_or_none()


async def create_scan(
    db: AsyncSession, *, request: Request, project_id: str, path: str, authorized: bool
) -> dict[str, object]:
    session = await require_current_session(db, request)
    user = session.user

    rl = await hit_rate_limit(
        db,
        key=f"scan_start:user:{user.id}",
        limit=SCAN_START_LIMIT,
        window_seconds=SCAN_START_WINDOW_SECONDS,
    )
    if not rl.allowed:
        await db.commit()
        raise ServiceError(
            429,
            "RATE_LIMITED",
            "Too many scan requests. Try again later.",
            retry_after=rl.retry_after,
        )
    await db.commit()

    project = await _get_owned_project(db, project_id=project_id, owner_id=user.id)
    if project is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    if not project.verified_at:
        raise ServiceError(403, "DOMAIN_NOT_VERIFIED", "Verify this domain first.")
    if not authorized:
        raise ServiceError(422, "VALIDATION_ERROR", "Authorization is required.")

    try:
        scan = await repository.create_scan(
            db,
            project_id=project.id,
            path=path,
            authorized_at=utc_now_iso(),
        )
        await create_audit_log(
            db,
            user_id=user.id,
            action="scan.start",
            target=scan.id,
            ip=_client_ip(request),
        )
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise ServiceError(
            409,
            "SCAN_ALREADY_ACTIVE",
            "A scan is already active for this project.",
        ) from exc
    await db.refresh(scan)
    return scan_to_response(scan)


async def list_scans(
    db: AsyncSession,
    *,
    request: Request,
    project_id: str | None,
    status: str | None,
    sort: str | None,
    page: int,
    page_size: int,
) -> dict[str, object]:
    from sqlalchemy import func, select

    from app.db.models import Project

    session = await require_current_session(db, request)
    user = session.user

    stmt = (
        select(Scan).join(Project, Project.id == Scan.project_id).where(Project.owner_id == user.id)
    )
    count_stmt = (
        select(func.count())
        .select_from(Scan)
        .join(Project, Project.id == Scan.project_id)
        .where(Project.owner_id == user.id)
    )
    if project_id:
        stmt = stmt.where(Scan.project_id == project_id)
        count_stmt = count_stmt.where(Scan.project_id == project_id)
    if status:
        stmt = stmt.where(Scan.status == status)
        count_stmt = count_stmt.where(Scan.status == status)

    sort_map = {
        "created_at": Scan.created_at.asc(),
        "-created_at": Scan.created_at.desc(),
        "status": Scan.status.asc(),
        "-status": Scan.status.desc(),
    }
    stmt = stmt.order_by(sort_map.get(sort or "-created_at", Scan.created_at.desc()))

    total = int((await db.execute(count_stmt)).scalar_one())
    offset = (page - 1) * page_size
    rows = list((await db.execute(stmt.offset(offset).limit(page_size))).scalars().all())
    return {
        "items": [scan_to_response(s) for s in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


async def get_scan(db: AsyncSession, *, request: Request, scan_id: str) -> dict[str, object]:
    session = await require_current_session(db, request)
    scan = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=session.user.id)
    if scan is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    data = scan_to_response(scan)
    checks = await repository.list_scan_checks(db, scan_id)
    findings = await repository.list_scan_findings(db, scan_id=scan_id, project_id=scan.project_id)
    data["checks"] = [{"check_id": c.check_id, "outcome": c.outcome} for c in checks]
    data["findings"] = findings
    return data


async def cancel_scan(db: AsyncSession, *, request: Request, scan_id: str) -> dict[str, object]:
    session = await require_current_session(db, request)
    user_id = session.user.id
    client_ip = _client_ip(request)

    scan = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=user_id)
    if scan is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")

    if scan.status == "queued":
        updated = await repository.cancel_scan_if_queued(db, scan_id=scan_id, owner_id=user_id)
        if updated is not None and updated.status == "cancelled":
            await create_audit_log(
                db,
                user_id=user_id,
                action="scan.cancel",
                target=scan_id,
                ip=client_ip,
            )
            await db.commit()
            refreshed = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=user_id)
            if refreshed is None:
                raise ServiceError(404, "NOT_FOUND", "Not found.")
            return scan_to_response(refreshed)
        # scan may have changed state between read and atomic cancel
        await db.rollback()
        scan = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=user_id)
        if scan is None:
            raise ServiceError(404, "NOT_FOUND", "Not found.")

    if scan.status == "running":
        updated = await repository.request_cancel_running(db, scan_id=scan_id, owner_id=user_id)
        if updated is not None and updated.cancel_requested:
            await create_audit_log(
                db,
                user_id=user_id,
                action="scan.cancel_requested",
                target=scan_id,
                ip=client_ip,
            )
            await db.commit()
            refreshed = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=user_id)
            if refreshed is None:
                raise ServiceError(404, "NOT_FOUND", "Not found.")
            return scan_to_response(refreshed)
        await db.rollback()
        scan = await get_scan_by_id_for_owner(db, scan_id=scan_id, owner_id=user_id)
        if scan is None:
            raise ServiceError(404, "NOT_FOUND", "Not found.")

    if scan.status in {"completed", "failed", "cancelled"}:
        return scan_to_response(scan)

    raise ServiceError(409, "SCAN_NOT_CANCELLABLE", "Scan cannot be cancelled.")
