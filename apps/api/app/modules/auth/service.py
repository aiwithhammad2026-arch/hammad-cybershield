from __future__ import annotations

import asyncio
import logging
import smtplib
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from urllib.parse import quote

from fastapi import Request, Response
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.passwords import (
    hash_password,
    validate_password,
    verify_dummy_password,
    verify_password,
)
from app.core.rate_limit import clear_rate_limit, hit_rate_limit
from app.core.security import (
    SESSION_COOKIE_NAME,
    cookie_secure,
    generate_token,
    hash_token,
)
from app.db.models import Session as SessionModel
from app.db.models import User
from app.modules.auth import repository

logger = logging.getLogger(__name__)

IDLE_TTL = timedelta(hours=24)
ABSOLUTE_TTL = timedelta(days=7)
RESET_TTL = timedelta(minutes=30)
LOGIN_LIMIT = 5
LOGIN_WINDOW = 15 * 60
REGISTER_LIMIT = 5
REGISTER_WINDOW = 60 * 60
RESET_LIMIT = 3
RESET_WINDOW = 60 * 60


@dataclass
class AuthError(Exception):
    status_code: int
    code: str
    message: str
    retry_after: int | None = None


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _client_ip(request: Request) -> str:
    # Do not trust X-Forwarded-* headers.
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _request_ua(request: Request) -> str | None:
    ua = request.headers.get("user-agent")
    return ua[:512] if ua else None


def _session_expiry(now: datetime) -> str:
    return _iso(now + ABSOLUTE_TTL)


def _is_expired(expires_at: str, now: datetime) -> bool:
    try:
        exp = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    return exp <= now


def _is_idle_expired(last_seen_at: str, now: datetime) -> bool:
    try:
        seen = datetime.fromisoformat(last_seen_at.replace("Z", "+00:00"))
    except ValueError:
        return True
    return seen + IDLE_TTL <= now


def set_session_cookie(
    response: Response, token: str, settings: Settings, request: Request
) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=cookie_secure(settings, request),
        path="/",
        max_age=int(ABSOLUTE_TTL.total_seconds()),
    )


def clear_session_cookie(response: Response, settings: Settings, request: Request) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        samesite="lax",
        secure=cookie_secure(settings, request),
        path="/",
    )


async def get_current_session(db: AsyncSession, request: Request) -> SessionModel | None:
    raw = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw:
        return None
    session = await repository.get_session_by_token_hash(db, hash_token(raw))
    if session is None:
        return None
    now = _utc_now()
    if _is_expired(session.expires_at, now) or _is_idle_expired(session.last_seen_at, now):
        await repository.delete_session_by_id(db, session.id)
        await db.commit()
        return None
    session.last_seen_at = _iso(now)
    await db.commit()
    await db.refresh(session)
    return session


async def registration_open(db: AsyncSession, settings: Settings) -> bool:
    if settings.allow_registration:
        return True
    return (await repository.count_users(db)) == 0


async def register_user(
    db: AsyncSession, *, request: Request, settings: Settings, name: str, email: str, password: str
) -> tuple[User, str]:
    pw_errors = validate_password(password)
    if pw_errors:
        raise AuthError(422, "VALIDATION_ERROR", pw_errors[0])

    ip = _client_ip(request)
    reg_limit = await hit_rate_limit(
        db, key=f"register:ip:{ip}", limit=REGISTER_LIMIT, window_seconds=REGISTER_WINDOW
    )
    if not reg_limit.allowed:
        await db.commit()
        raise AuthError(
            429, "RATE_LIMITED", "Too many requests.", retry_after=reg_limit.retry_after
        )

    # First-account race protection: write lock transaction.
    if db.in_transaction():
        await db.commit()
    await db.execute(text("BEGIN IMMEDIATE"))
    try:
        users_count = await repository.count_users(db)
        if users_count > 0 and not settings.allow_registration:
            await repository.create_audit_log(
                db, user_id=None, action="register_blocked", target=email.lower(), ip=ip
            )
            await db.commit()
            raise AuthError(403, "REGISTRATION_CLOSED", "Registration is closed.")

        existing = await repository.get_user_by_email(db, email)
        if existing is not None:
            await repository.create_audit_log(
                db, user_id=None, action="register_duplicate", target=email.lower(), ip=ip
            )
            await db.commit()
            raise AuthError(409, "ACCOUNT_EXISTS", "Unable to create account.")

        password_hash = await hash_password(password)
        user = await repository.create_user(
            db,
            email=email.strip().lower(),
            name=name.strip(),
            password_hash=password_hash,
            terms_accepted_at=_iso(_utc_now()),
        )
        raw_session = generate_token(32)
        await repository.create_session(
            db,
            user_id=user.id,
            token_hash=hash_token(raw_session),
            csrf_token=generate_token(32),
            user_agent=_request_ua(request),
            expires_at=_session_expiry(_utc_now()),
        )
        await repository.create_audit_log(
            db, user_id=user.id, action="register_success", target=user.email, ip=ip
        )
        await db.commit()
        return user, raw_session
    except Exception:
        await db.rollback()
        raise


async def login_user(
    db: AsyncSession, *, request: Request, settings: Settings, email: str, password: str
) -> tuple[User, str]:
    ip = _client_ip(request)
    email_key = email.strip().lower()
    email_limit = await hit_rate_limit(
        db, key=f"login:email:{email_key}", limit=LOGIN_LIMIT, window_seconds=LOGIN_WINDOW
    )
    ip_limit = await hit_rate_limit(
        db, key=f"login:ip:{ip}", limit=LOGIN_LIMIT, window_seconds=LOGIN_WINDOW
    )
    retry_after = max(email_limit.retry_after, ip_limit.retry_after)
    if not email_limit.allowed or not ip_limit.allowed:
        await repository.create_audit_log(
            db, user_id=None, action="login_rate_limited", target=email_key, ip=ip
        )
        await db.commit()
        raise AuthError(
            429, "RATE_LIMITED", "Too many requests. Try again later.", retry_after=retry_after
        )

    user = await repository.get_user_by_email(db, email_key)
    if user is None:
        await verify_dummy_password(password)
        await repository.create_audit_log(
            db, user_id=None, action="login_failure", target=email_key, ip=ip
        )
        await db.commit()
        raise AuthError(401, "BAD_CREDENTIALS", "Invalid email or password.")

    ok, needs_rehash = await verify_password(user.password_hash, password)
    if not ok:
        await repository.create_audit_log(
            db, user_id=user.id, action="login_failure", target=email_key, ip=ip
        )
        await db.commit()
        raise AuthError(401, "BAD_CREDENTIALS", "Invalid email or password.")

    if needs_rehash:
        user.password_hash = await hash_password(password)

    raw_session = generate_token(32)
    await repository.create_session(
        db,
        user_id=user.id,
        token_hash=hash_token(raw_session),
        csrf_token=generate_token(32),
        user_agent=_request_ua(request),
        expires_at=_session_expiry(_utc_now()),
    )
    await clear_rate_limit(db, key=f"login:email:{email_key}")
    await clear_rate_limit(db, key=f"login:ip:{ip}")
    await repository.create_audit_log(
        db, user_id=user.id, action="login_success", target=email_key, ip=ip
    )
    await db.commit()
    return user, raw_session


async def logout_user(db: AsyncSession, *, request: Request) -> None:
    raw = request.cookies.get(SESSION_COOKIE_NAME)
    if raw:
        session = await repository.get_session_by_token_hash(db, hash_token(raw))
        if session is not None:
            await repository.create_audit_log(
                db,
                user_id=session.user_id,
                action="logout",
                target=session.user_id,
                ip=_client_ip(request),
            )
            await repository.delete_session_by_id(db, session.id)
            await db.commit()
            return
    await db.commit()


async def request_password_reset(
    db: AsyncSession, *, request: Request, settings: Settings, email: str
) -> tuple[str, str] | None:
    ip = _client_ip(request)
    limit = await hit_rate_limit(
        db, key=f"reset:ip:{ip}", limit=RESET_LIMIT, window_seconds=RESET_WINDOW
    )
    if not limit.allowed:
        await db.commit()
        raise AuthError(
            429,
            "RATE_LIMITED",
            "Too many requests. Try again later.",
            retry_after=limit.retry_after,
        )

    user = await repository.get_user_by_email(db, email.strip().lower())
    raw_token: str | None = None
    if user is not None:
        raw_token = generate_token(32)
        await repository.create_password_reset(
            db,
            user_id=user.id,
            token_hash=hash_token(raw_token),
            expires_at=_iso(_utc_now() + RESET_TTL),
        )
        await repository.create_audit_log(
            db, user_id=user.id, action="password_reset_requested", target=user.email, ip=ip
        )
        await db.commit()
        return raw_token, user.email
    await repository.create_audit_log(
        db,
        user_id=None,
        action="password_reset_requested",
        target=email.strip().lower(),
        ip=ip,
    )
    await db.commit()
    return None


def build_reset_link(settings: Settings, token: str) -> str:
    return f"{settings.app_origin}/reset-password?token={quote(token, safe='')}"


async def create_cli_reset_link(db: AsyncSession, *, settings: Settings, email: str) -> str | None:
    user = await repository.get_user_by_email(db, email.strip().lower())
    if user is None:
        await repository.create_audit_log(
            db,
            user_id=None,
            action="password_reset_requested_cli",
            target=email.strip().lower(),
            ip="cli",
        )
        await db.commit()
        return None
    raw_token = generate_token(32)
    await repository.create_password_reset(
        db,
        user_id=user.id,
        token_hash=hash_token(raw_token),
        expires_at=_iso(_utc_now() + RESET_TTL),
    )
    await repository.create_audit_log(
        db, user_id=user.id, action="password_reset_requested_cli", target=user.email, ip="cli"
    )
    await db.commit()
    return build_reset_link(settings, raw_token)


async def send_reset_email(settings: Settings, *, email: str, reset_link: str) -> None:
    if not settings.email_enabled:
        return
    if not settings.smtp_host or not (settings.smtp_from or settings.smtp_user):
        logger.warning("Password reset email not sent: SMTP is not fully configured")
        return

    def _send() -> None:
        msg = EmailMessage()
        msg["Subject"] = "Reset your Hammad CyberShield password"
        msg["From"] = settings.smtp_from or settings.smtp_user
        msg["To"] = email
        msg.set_content(
            "A password reset was requested for your account.\n\n"
            f"Reset link (valid for 30 minutes, single use): {reset_link}\n\n"
            "If you did not request this, you can ignore this message."
        )
        context = ssl.create_default_context()
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as smtp:
            smtp.starttls(context=context)
            if settings.smtp_user:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(msg)

    try:
        await asyncio.to_thread(_send)
    except Exception as exc:
        logger.warning("Password reset email failed to send: %s", type(exc).__name__)


async def reset_password(db: AsyncSession, *, request: Request, token: str, password: str) -> None:
    pw_errors = validate_password(password)
    if pw_errors:
        raise AuthError(422, "VALIDATION_ERROR", pw_errors[0])

    reset = await repository.get_password_reset_by_hash(db, hash_token(token))
    now = _utc_now()
    if reset is None or reset.used_at is not None or _is_expired(reset.expires_at, now):
        raise AuthError(400, "TOKEN_INVALID", "Reset token is invalid or expired.")

    user = await repository.get_user_by_id(db, reset.user_id)
    if user is None:
        raise AuthError(400, "TOKEN_INVALID", "Reset token is invalid or expired.")

    new_password_hash = await hash_password(password)
    claimed = await repository.claim_password_reset(db, reset_id=reset.id, now_iso=_iso(now))
    if not claimed:
        await db.rollback()
        raise AuthError(400, "TOKEN_INVALID", "Reset token is invalid or expired.")

    user.password_hash = new_password_hash
    await repository.delete_sessions_for_user(db, user.id)
    await repository.invalidate_unused_password_resets_for_user(
        db, user_id=user.id, now_iso=_iso(now), exclude_reset_id=reset.id
    )
    await repository.create_audit_log(
        db,
        user_id=user.id,
        action="password_reset_completed",
        target=user.email,
        ip=_client_ip(request),
    )
    await db.commit()


async def require_current_session(db: AsyncSession, request: Request) -> SessionModel:
    session = await get_current_session(db, request)
    if session is None or session.user is None:
        raise AuthError(401, "NOT_SIGNED_IN", "Authentication required.")
    return session


PWCHANGE_LIMIT = 5
PWCHANGE_WINDOW = 15 * 60


async def change_password(
    db: AsyncSession, *, request: Request, current_password: str, new_password: str
) -> None:
    session = await require_current_session(db, request)
    user = session.user

    rl = await hit_rate_limit(
        db,
        key=f"pwchange:user:{user.id}",
        limit=PWCHANGE_LIMIT,
        window_seconds=PWCHANGE_WINDOW,
    )
    if not rl.allowed:
        await repository.create_audit_log(
            db,
            user_id=user.id,
            action="password_change_rate_limited",
            target=user.email,
            ip=_client_ip(request),
        )
        await db.commit()
        raise AuthError(
            429, "RATE_LIMITED", "Too many requests. Try again later.", retry_after=rl.retry_after
        )

    ok, _ = await verify_password(user.password_hash, current_password)
    if not ok:
        await repository.create_audit_log(
            db,
            user_id=user.id,
            action="password_change_failure",
            target=user.email,
            ip=_client_ip(request),
        )
        await db.commit()
        raise AuthError(401, "BAD_CREDENTIALS", "Invalid email or password.")

    pw_errors = validate_password(new_password)
    if pw_errors:
        raise AuthError(422, "VALIDATION_ERROR", pw_errors[0])

    user.password_hash = await hash_password(new_password)
    await repository.delete_other_sessions_for_user(db, user.id, session.id)
    await repository.invalidate_unused_password_resets_for_user(
        db, user_id=user.id, now_iso=_iso(_utc_now())
    )
    # Rotate CSRF token for current session.
    session.csrf_token = generate_token(32)
    await clear_rate_limit(db, key=f"pwchange:user:{user.id}")
    await repository.create_audit_log(
        db,
        user_id=user.id,
        action="password_change_success",
        target=user.email,
        ip=_client_ip(request),
    )
    await db.commit()
