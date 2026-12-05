from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.config import get_settings
from app.core.errors import error_response, get_request_id, install_error_handlers
from app.core.security import (
    CSRF_HEADER,
    MAX_REQUEST_BODY_BYTES,
    SESSION_COOKIE_NAME,
    apply_security_headers,
    hash_token,
    is_state_changing,
    json_content_type,
    normalize_origin,
)
from app.modules.assistant.router import router as assistant_router
from app.modules.auth.router import router as auth_router
from app.modules.dashboard.router import router as dashboard_router
from app.modules.findings.router import router as findings_router
from app.modules.health.router import router as health_router
from app.modules.me.router import router as me_router
from app.modules.notifications.router import router as notifications_router
from app.modules.projects.router import router as projects_router
from app.modules.reports.router import router as reports_router
from app.modules.scans.router import router as scans_router


def _normalize_host_header(host_header: str) -> str:
    value = host_header.strip().lower()
    if not value:
        return ""
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return ""
        return value[1:end]
    # IPv6 without brackets is ambiguous with :port; only split single-colon host:port.
    if value.count(":") == 1:
        return value.split(":", 1)[0]
    return value


class RequestIDMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request_id = request.headers.get("x-request-id") or uuid4().hex
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        settings = get_settings()
        response = await call_next(request)
        apply_security_headers(response, settings, request.url.path)
        return response


class HostAllowListMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        settings = get_settings()
        host = _normalize_host_header(request.headers.get("host", ""))
        allowed = {h.strip().lower().strip("[]") for h in settings.allowed_hosts}
        if not host or host not in allowed:
            response = error_response(
                status_code=400,
                code="INVALID_HOST",
                message="Host not allowed.",
                request_id=get_request_id(request),
            )
            return apply_security_headers(response, settings, request.url.path)
        return await call_next(request)


class BodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {
            k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])
        }
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_bytes:
                    request = Request(scope)
                    response = error_response(
                        status_code=413,
                        code="REQUEST_TOO_LARGE",
                        message="Request body too large.",
                        request_id=get_request_id(request),
                    )
                    apply_security_headers(response, get_settings(), scope.get("path", ""))
                    await response(scope, receive, send)
                    return
            except ValueError:
                pass

        received = 0
        body_chunks: list[bytes] = []
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] != "http.request":
                body_chunks.append(b"")
                more_body = False
                break
            chunk = message.get("body", b"")
            received += len(chunk)
            if received > self.max_bytes:
                request = Request(scope)
                response = error_response(
                    status_code=413,
                    code="REQUEST_TOO_LARGE",
                    message="Request body too large.",
                    request_id=get_request_id(request),
                )
                apply_security_headers(response, get_settings(), scope.get("path", ""))
                # Drain remaining body? Not necessary; respond and return.
                await response(scope, receive, send)
                return
            body_chunks.append(chunk)
            more_body = message.get("more_body", False)

        body = b"".join(body_chunks)
        body_sent = False

        async def replay_receive() -> Message:
            nonlocal body_sent
            if body_sent:
                # Body was fully buffered above; forward disconnect/other messages.
                return await receive()
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay_receive, send)


class OriginCSRFMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if not is_state_changing(request):
            return await call_next(request)

        settings = get_settings()
        request_origin = normalize_origin(request.headers.get("origin", ""))
        expected_origin = settings.app_origin
        if not request_origin or request_origin != expected_origin:
            response = error_response(
                status_code=403,
                code="CSRF_FAILED",
                message="Invalid origin.",
                request_id=get_request_id(request),
            )
            return apply_security_headers(response, settings, request.url.path)

        session_row = await _load_session_for_request(request)
        request.state.auth_session = session_row
        request.state.auth_user = session_row.user if session_row else None

        if session_row and session_row.user_id:
            csrf_token = request.headers.get(CSRF_HEADER, "")
            import secrets

            if not csrf_token or not secrets.compare_digest(csrf_token, session_row.csrf_token):
                response = error_response(
                    status_code=403,
                    code="CSRF_FAILED",
                    message="Invalid CSRF token.",
                    request_id=get_request_id(request),
                )
                return apply_security_headers(response, settings, request.url.path)
        else:
            # Signed-out state-changing requests require a JSON content type.
            content_length = request.headers.get("content-length")
            transfer_encoding = request.headers.get("transfer-encoding", "")
            has_body = False
            if content_length is not None:
                try:
                    has_body = int(content_length) > 0
                except ValueError:
                    has_body = True
            elif transfer_encoding:
                has_body = True
            if has_body and not json_content_type(request):
                response = error_response(
                    status_code=400,
                    code="BAD_REQUEST",
                    message="JSON content type required.",
                    request_id=get_request_id(request),
                )
                return apply_security_headers(response, settings, request.url.path)

        return await call_next(request)


async def _load_session_for_request(request: Request):  # type: ignore[no-untyped-def]
    # Lazy import to avoid circular deps during app import.
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import select
    from sqlalchemy.orm import selectinload

    from app.db.models import Session as SessionModel
    from app.db.session import get_session_local

    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        return None
    token_hash = hash_token(raw_token)
    session_local = get_session_local()
    async with session_local() as db:
        result = await db.execute(
            select(SessionModel)
            .options(selectinload(SessionModel.user))
            .where(SessionModel.token_hash == token_hash)
        )
        session_row = result.scalar_one_or_none()
        if session_row is None:
            return None
        now = datetime.now(UTC)
        try:
            expires_at = datetime.fromisoformat(session_row.expires_at.replace("Z", "+00:00"))
            last_seen_at = datetime.fromisoformat(session_row.last_seen_at.replace("Z", "+00:00"))
        except ValueError:
            await db.delete(session_row)
            await db.commit()
            return None
        if expires_at <= now or last_seen_at + timedelta(hours=24) <= now:
            await db.delete(session_row)
            await db.commit()
            return None
        return session_row


async def _cleanup_orphan_report_files_best_effort() -> None:
    import logging

    from app.db.session import get_session_local
    from app.modules.reports.repository import list_report_file_names
    from app.modules.reports.storage import cleanup_orphan_report_files

    logger = logging.getLogger(__name__)
    settings = get_settings()
    try:
        session_local = get_session_local()
        async with session_local() as db:
            known = await list_report_file_names(db)
        removed = cleanup_orphan_report_files(settings.reports_path, known)
        if removed:
            logger.info("report_orphan_cleanup_removed count=%s", removed)
    except Exception:
        logger.warning("report_orphan_cleanup_failed", exc_info=True)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None]:
    settings = get_settings()
    db_path = settings.database_path
    if db_path is not None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
    settings.reports_path.mkdir(parents=True, exist_ok=True)
    await _cleanup_orphan_report_files_best_effort()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Hammad CyberShield API",
        version="0.1.0",
        docs_url="/docs" if not settings.is_production else None,
        redoc_url=None,
        openapi_url="/openapi.json" if not settings.is_production else None,
        lifespan=lifespan,
    )
    install_error_handlers(app)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(OriginCSRFMiddleware)
    app.add_middleware(HostAllowListMiddleware)
    app.add_middleware(RequestIDMiddleware)
    app.add_middleware(BodySizeLimitMiddleware)
    api_prefix = "/api/v1"
    app.include_router(health_router, prefix=api_prefix)
    app.include_router(auth_router, prefix=api_prefix)
    app.include_router(me_router, prefix=api_prefix)
    app.include_router(dashboard_router, prefix=api_prefix)
    app.include_router(projects_router, prefix=api_prefix)
    app.include_router(scans_router, prefix=api_prefix)
    app.include_router(findings_router, prefix=api_prefix)
    app.include_router(reports_router, prefix=api_prefix)
    app.include_router(notifications_router, prefix=api_prefix)
    app.include_router(assistant_router, prefix=api_prefix)
    return app


app = create_app()
