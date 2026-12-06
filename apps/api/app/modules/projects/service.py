from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rate_limit import hit_rate_limit
from app.db.models import Project
from app.modules.auth.repository import create_audit_log, utc_now_iso
from app.modules.auth.service import require_current_session
from app.modules.projects import repository
from app.scanner.client import SafeClient, SafeClientError, normalize_hostname

VERIFY_LIMIT = 10
VERIFY_WINDOW_SECONDS = 3600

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


def normalize_domain(raw: str) -> str:
    try:
        return normalize_hostname(raw)
    except Exception as exc:
        raise ServiceError(400, "INVALID_TARGET", "Invalid domain.") from exc


def project_to_response(project: Project) -> dict[str, object]:
    return {
        "id": project.id,
        "name": project.name,
        "domain": project.domain,
        "verification_token": project.verification_token,
        "verified_at": project.verified_at,
        "created_at": project.created_at,
        "last_scan_at": None,
        "risk": None,
    }


async def create_project(
    db: AsyncSession, *, request: Request, name: str, domain: str
) -> dict[str, object]:
    session = await require_current_session(db, request)
    user = session.user
    normalized_domain = normalize_domain(domain)
    token = secrets.token_urlsafe(24)

    existing = await repository.get_project_by_owner_domain(
        db, owner_id=user.id, domain=normalized_domain
    )
    if existing is not None:
        raise ServiceError(409, "PROJECT_EXISTS", "Project already exists.")

    try:
        project = await repository.create_project(
            db,
            owner_id=user.id,
            name=name.strip(),
            domain=normalized_domain,
            verification_token=token,
        )
        await create_audit_log(
            db,
            user_id=user.id,
            action="project.create",
            target=project.id,
            ip=_client_ip(request),
        )
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise ServiceError(409, "PROJECT_EXISTS", "Project already exists.") from exc
    await db.refresh(project)
    return project_to_response(project)


async def list_projects(
    db: AsyncSession,
    *,
    request: Request,
    q: str | None,
    verified: bool | None,
    sort: str | None,
    page: int,
    page_size: int,
) -> dict[str, object]:
    session = await require_current_session(db, request)
    user = session.user
    items, total = await repository.list_projects(
        db,
        owner_id=user.id,
        q=q,
        verified=verified,
        sort=sort,
        page=page,
        page_size=page_size,
    )
    return {
        "items": [project_to_response(p) for p in items],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


async def get_project(db: AsyncSession, *, request: Request, project_id: str) -> dict[str, object]:
    session = await require_current_session(db, request)
    project = await repository.get_project_by_id_owner(
        db, project_id=project_id, owner_id=session.user.id
    )
    if project is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    return {"project": project_to_response(project), "trend": []}


async def update_project(
    db: AsyncSession, *, request: Request, project_id: str, name: str
) -> dict[str, object]:
    session = await require_current_session(db, request)
    project = await repository.get_project_by_id_owner(
        db, project_id=project_id, owner_id=session.user.id
    )
    if project is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    project.name = name.strip()
    await create_audit_log(
        db,
        user_id=session.user.id,
        action="project.update",
        target=project.id,
        ip=_client_ip(request),
    )
    await db.commit()
    await db.refresh(project)
    return project_to_response(project)


async def delete_project(db: AsyncSession, *, request: Request, project_id: str) -> None:
    session = await require_current_session(db, request)
    project = await repository.get_project_by_id_owner(
        db, project_id=project_id, owner_id=session.user.id
    )
    if project is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    project_id_value = project.id
    user_id = session.user.id
    # Collect report file names before cascade delete removes report rows.
    from app.core.config import get_settings
    from app.modules.reports.repository import list_report_file_names_for_project
    from app.modules.reports.storage import delete_report_file

    report_files = await list_report_file_names_for_project(
        db, project_id=project_id_value, owner_id=user_id
    )
    await repository.delete_project(db, project)
    await create_audit_log(
        db,
        user_id=user_id,
        action="project.delete",
        target=project_id_value,
        ip=_client_ip(request),
    )
    await db.commit()
    settings = get_settings()
    for name in report_files:
        delete_report_file(settings.reports_path, name)


async def _check_verify_rate_limit(db: AsyncSession, *, user_id: str) -> None:
    rl = await hit_rate_limit(
        db,
        key=f"domain_verify:user:{user_id}",
        limit=VERIFY_LIMIT,
        window_seconds=VERIFY_WINDOW_SECONDS,
    )
    if not rl.allowed:
        await db.commit()
        raise ServiceError(
            429,
            "RATE_LIMITED",
            "Too many verification attempts. Try again later.",
            retry_after=rl.retry_after,
        )
    await db.commit()


async def _verify_dns(
    *, domain: str, token: str, resolver: object | None, transport_factory: object | None
) -> tuple[bool, str]:
    try:
        client = SafeClient(resolver=resolver, transport_factory=transport_factory)  # type: ignore[arg-type]
        txt_values = await client.lookup_verify_txt(domain)
    except SafeClientError:
        return False, "Verification failed."
    except Exception as exc:
        logger.warning("domain_verification_unexpected_error type=%s", type(exc).__name__)
        return False, "Verification failed."
    expected = f"cybershield-verify={token}"
    if any(value.strip() == expected for value in txt_values):
        return True, "Domain verified."
    return False, "Verification token not found."


async def _verify_file(
    *, domain: str, token: str, resolver: object | None, transport_factory: object | None
) -> tuple[bool, str]:
    url = f"https://{domain}/.well-known/cybershield.txt"
    try:
        client = SafeClient(resolver=resolver, transport_factory=transport_factory)  # type: ignore[arg-type]
        response = await client.fetch_url(url)
    except SafeClientError:
        return False, "Verification failed."
    except Exception as exc:
        logger.warning("domain_verification_unexpected_error type=%s", type(exc).__name__)
        return False, "Verification failed."
    if response.status_code != 200:
        return False, "Verification failed."
    if response.text.strip() == token:
        return True, "Domain verified."
    return False, "Verification token not found."


async def verify_project(
    db: AsyncSession,
    *,
    request: Request,
    project_id: str,
    method: str,
    resolver: object | None = None,
    transport_factory: object | None = None,
) -> dict[str, object]:
    session = await require_current_session(db, request)
    user = session.user

    # Count limit before any network call.
    await _check_verify_rate_limit(db, user_id=user.id)

    # Read project without holding a write lock during network calls.
    project = await repository.get_project_by_id_owner(db, project_id=project_id, owner_id=user.id)
    if project is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")
    domain = project.domain
    token = project.verification_token
    owner_id = user.id
    pid = project.id

    # End read transaction before network.
    await db.rollback()

    if method == "dns":
        ok, message = await _verify_dns(
            domain=domain, token=token, resolver=resolver, transport_factory=transport_factory
        )
    else:
        ok, message = await _verify_file(
            domain=domain, token=token, resolver=resolver, transport_factory=transport_factory
        )

    # Re-fetch after network; project may have been deleted.
    project_after = await repository.get_project_by_id_owner(db, project_id=pid, owner_id=owner_id)
    if project_after is None:
        raise ServiceError(404, "NOT_FOUND", "Not found.")

    if ok:
        if project_after.verified_at is None:
            project_after.verified_at = utc_now_iso()
        await create_audit_log(
            db,
            user_id=owner_id,
            action="project.verify.success",
            target=pid,
            ip=_client_ip(request),
        )
        await db.commit()
        return {"verified": True, "method": method, "message": message}

    await create_audit_log(
        db,
        user_id=owner_id,
        action="project.verify.failure",
        target=pid,
        ip=_client_ip(request),
    )
    await db.commit()
    return {"verified": False, "method": method, "message": message}
