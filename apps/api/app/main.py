from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings
from app.core.errors import error_response, get_request_id, install_error_handlers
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


class HostAllowListMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        settings = get_settings()
        host = _normalize_host_header(request.headers.get("host", ""))
        allowed = {h.strip().lower().strip("[]") for h in settings.allowed_hosts}
        if not host or host not in allowed:
            return error_response(
                status_code=400,
                code="INVALID_HOST",
                message="Host not allowed.",
                request_id=get_request_id(request),
            )
        return await call_next(request)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None]:
    settings = get_settings()
    db_path = settings.database_url
    if db_path.startswith("sqlite+aiosqlite:///"):
        raw_path = db_path.replace("sqlite+aiosqlite:///", "", 1)
        Path(raw_path).parent.mkdir(parents=True, exist_ok=True)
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
    app.add_middleware(HostAllowListMiddleware)
    app.add_middleware(RequestIDMiddleware)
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
