from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from urllib.parse import urlparse

from fastapi import Request
from starlette.responses import Response

from app.core.config import Settings

CSRF_HEADER = "X-CSRF-Token"
SESSION_COOKIE_NAME = "cs_session"
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
MAX_REQUEST_BODY_BYTES = 64 * 1024


@dataclass(frozen=True)
class SecurityHeadersConfig:
    csp: str
    hsts: bool


def normalize_origin(value: str) -> str:
    raw = value.strip()
    if not raw:
        return ""
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.netloc:
        return ""
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return ""
    host = (parsed.hostname or "").lower()
    if not host:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    default_port = 443 if scheme == "https" else 80
    netloc = host if port is None or port == default_port else f"{host}:{port}"
    return f"{scheme}://{netloc}"


def build_security_headers(settings: Settings, request_path: str = "") -> dict[str, str]:
    csp = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    )
    # Relax CSP only for dev docs so FastAPI Swagger/ReDoc assets can load.
    if not settings.is_production and request_path in {"/docs", "/docs/oauth2-redirect", "/redoc"}:
        csp = (
            "default-src 'self'; "
            "img-src 'self' data: https://fastapi.tiangolo.com; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "object-src 'none'; "
            "base-uri 'none'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
    headers = {
        "Content-Security-Policy": csp,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }
    if settings.app_url_is_https:
        headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return headers


def apply_security_headers(
    response: Response, settings: Settings, request_path: str = ""
) -> Response:
    for key, value in build_security_headers(settings, request_path).items():
        response.headers.setdefault(key, value)
    return response


def generate_token(num_bytes: int = 32) -> str:
    return secrets.token_urlsafe(num_bytes)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def origin_from_request(request: Request) -> str:
    return normalize_origin(request.headers.get("origin", ""))


def is_state_changing(request: Request) -> bool:
    return request.method.upper() in STATE_CHANGING_METHODS


def request_is_https(request: Request) -> bool:
    # Do not trust X-Forwarded-* headers. Only the actual request scheme is used.
    return request.url.scheme == "https"


def cookie_secure(settings: Settings, request: Request) -> bool:
    return settings.cookie_secure or settings.app_url_is_https or request_is_https(request)


def json_content_type(request: Request) -> bool:
    content_type = request.headers.get("content-type", "")
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type == "application/json" or media_type.endswith("+json")
