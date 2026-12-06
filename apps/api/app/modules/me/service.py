from __future__ import annotations

import logging
from dataclasses import dataclass

from fastapi import Request
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.passwords import verify_password
from app.core.rate_limit import clear_rate_limit, hit_rate_limit
from app.db.models import User
from app.modules.auth.repository import create_audit_log
from app.modules.auth.service import require_current_session
from app.modules.me import repository as me_repository
from app.modules.reports.storage import delete_report_file

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ServiceError(Exception):
    status_code: int
    code: str
    message: str


def _client_ip(request: Request) -> str | None:
    host = request.client.host if request.client else None
    return host or None


def me_to_response(user: object) -> dict[str, object]:
    return {
        "id": user.id,  # type: ignore[attr-defined]
        "email": user.email,  # type: ignore[attr-defined]
        "name": user.name,  # type: ignore[attr-defined]
        "theme": user.theme,  # type: ignore[attr-defined]
        "notify_scan": bool(user.notify_scan),  # type: ignore[attr-defined]
        "notify_findings": bool(user.notify_findings),  # type: ignore[attr-defined]
    }


async def update_me(
    db: AsyncSession,
    *,
    request: Request,
    name: str | None,
    theme: str | None,
    notify_scan: bool | None,
    notify_findings: bool | None,
) -> dict[str, object]:
    session = await require_current_session(db, request)
    user = session.user

    changed = False

    if name is not None:
        cleaned = name.strip()
        if not cleaned:
            raise ServiceError(422, "VALIDATION_ERROR", "Name cannot be empty.")
        if len(cleaned) > 100:
            raise ServiceError(422, "VALIDATION_ERROR", "Name is too long.")
        if cleaned != user.name:
            user.name = cleaned
            changed = True

    if theme is not None and theme != user.theme:
        user.theme = theme
        changed = True

    if notify_scan is not None:
        value = 1 if notify_scan else 0
        if value != int(user.notify_scan):
            user.notify_scan = value
            changed = True

    if notify_findings is not None:
        value = 1 if notify_findings else 0
        if value != int(user.notify_findings):
            user.notify_findings = value
            changed = True

    if changed:
        await create_audit_log(
            db,
            user_id=user.id,
            action="me.update",
            target=user.id,
            ip=_client_ip(request),
        )
        await db.commit()
        await db.refresh(user)

    return me_to_response(user)


DELETE_LIMIT = 5
DELETE_WINDOW = 15 * 60


@dataclass(frozen=True)
class DeleteMeError(Exception):
    status_code: int
    code: str
    message: str
    retry_after: int | None = None


async def delete_me(
    db: AsyncSession,
    *,
    request: Request,
    password: str,
) -> list[str]:
    """Delete the authenticated account. Returns report file names to delete from disk."""
    session = await require_current_session(db, request)
    user = session.user

    rl = await hit_rate_limit(
        db,
        key=f"account_delete:user:{user.id}",
        limit=DELETE_LIMIT,
        window_seconds=DELETE_WINDOW,
    )
    if not rl.allowed:
        await create_audit_log(
            db,
            user_id=user.id,
            action="account_delete_rate_limited",
            target="self",
            ip=_client_ip(request),
        )
        await db.commit()
        raise DeleteMeError(
            429, "RATE_LIMITED", "Too many requests. Try again later.", retry_after=rl.retry_after
        )

    ok, _ = await verify_password(user.password_hash, password)
    if not ok:
        await create_audit_log(
            db,
            user_id=user.id,
            action="account_delete_failure",
            target="self",
            ip=_client_ip(request),
        )
        await db.commit()
        raise DeleteMeError(401, "BAD_CREDENTIALS", "Invalid email or password.")

    # Same DB transaction: active-scan check + deletion must be atomic.
    # We perform check + mutations in the current session transaction and commit once.
    try:
        if await me_repository.user_has_active_scan(db, user_id=user.id):
            await db.rollback()
            raise DeleteMeError(
                409,
                "SCAN_IN_PROGRESS",
                "A scan is queued or running. Cancel it or wait for it to finish "
                "before deleting your account.",
            )

        report_files = await me_repository.list_report_file_names_for_owner(db, user_id=user.id)

        # Scrub personal data from audit rows (keeps rows/actions/timestamps).
        # - clears ip for user-owned rows
        # - clears ip + redacts target for rows whose target == user email (incl. user_id NULL)
        # - redacts target for user-owned rows whose target contains the email
        # AuditLog has `ip` only (no user_agent column exists in schema).
        await me_repository.scrub_audit_personal_data_for_user(
            db, user_id=user.id, email=user.email, name=user.name
        )

        # Remove rate-limit keys that contain the email (e.g. login:email:<email>).
        await me_repository.delete_rate_limits_for_email(db, email=user.email)

        # One anonymized deletion audit row (no email/name/token).
        await create_audit_log(
            db,
            user_id=None,
            action="account_delete_success",
            target="self",
            ip=None,
        )

        # Delete user; FK cascades remove sessions/resets/projects/scans/checks/
        # findings/occurrences/reports/notifications.
        await db.execute(delete(User).where(User.id == user.id))

        # Clear user-id keyed rate limits.
        await clear_rate_limit(db, key=f"account_delete:user:{user.id}")
        await clear_rate_limit(db, key=f"pwchange:user:{user.id}")
        await db.commit()
    except DeleteMeError:
        raise
    except Exception:
        await db.rollback()
        raise

    # Best-effort file cleanup after commit. Missing files are OK.
    settings = get_settings()
    for name in report_files:
        try:
            delete_report_file(settings.reports_path, name)
        except Exception:
            logger.warning("account_delete_report_file_cleanup_failed name=%s", name)
        # Best-effort tmp cleanup for this name.
        try:
            tmp = settings.reports_path / (name + ".tmp")
            if tmp.exists():
                tmp.unlink()
        except Exception:
            logger.warning("account_delete_report_tmp_cleanup_failed name=%s", name)

    return report_files
