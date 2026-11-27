from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings
from app.modules.health.router import router as health_router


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


class HostAllowListMiddleware(BaseHTTPMiddleware):
    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        settings = get_settings()
        host = _normalize_host_header(request.headers.get("host", ""))
        allowed = {h.strip().lower().strip("[]") for h in settings.allowed_hosts}
        if not host or host not in allowed:
            return JSONResponse(
                status_code=400,
                content={"error": {"code": "INVALID_HOST", "message": "Host not allowed."}},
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
    app.add_middleware(HostAllowListMiddleware)
    app.include_router(health_router, prefix="/api/v1")
    return app


app = create_app()
