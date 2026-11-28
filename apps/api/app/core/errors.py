from collections.abc import Mapping, Sequence
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.schemas.common import ErrorBody, ErrorResponse


def get_request_id(request: Request) -> str:
    request_id = getattr(request.state, "request_id", None)
    if isinstance(request_id, str) and request_id:
        return request_id
    request_id = uuid4().hex
    request.state.request_id = request_id
    return request_id


def error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    request_id: str,
    fields: dict[str, Any] | None = None,
) -> JSONResponse:
    payload = ErrorResponse(
        error=ErrorBody(
            code=code,
            message=message,
            fields=fields or {},
            request_id=request_id,
        )
    )
    return JSONResponse(
        status_code=status_code,
        content=payload.model_dump(),
        headers={"X-Request-ID": request_id},
    )


def _loc_to_field(loc: tuple[Any, ...] | list[Any]) -> str:
    parts = [str(part) for part in loc if part not in {"body", "query", "path", "header"}]
    return ".".join(parts) if parts else "request"


def _sanitize_validation_errors(errors: Sequence[Mapping[str, Any]]) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for err in errors:
        loc = err.get("loc", [])
        if not isinstance(loc, (tuple, list)):
            loc = ["request"]
        field = _loc_to_field(loc)
        msg = err.get("msg", "Invalid value.")
        if not isinstance(msg, str):
            msg = "Invalid value."
        fields.setdefault(field, []).append(msg)
    return fields


def _status_code_to_error(code: int) -> tuple[str, str]:
    mapping = {
        400: ("BAD_REQUEST", "Bad request."),
        401: ("NOT_SIGNED_IN", "Authentication required."),
        403: ("FORBIDDEN", "Forbidden."),
        404: ("NOT_FOUND", "Not found."),
        405: ("METHOD_NOT_ALLOWED", "Method not allowed."),
        413: ("REQUEST_TOO_LARGE", "Request body too large."),
        422: ("VALIDATION_ERROR", "Validation failed."),
        429: ("RATE_LIMITED", "Too many requests."),
        500: ("INTERNAL_ERROR", "Internal server error."),
        501: ("NOT_IMPLEMENTED", "Not implemented."),
        503: ("SERVICE_UNAVAILABLE", "Service unavailable."),
    }
    return mapping.get(code, ("HTTP_ERROR", "Request failed."))


def not_implemented_response(request: Request) -> JSONResponse:
    return error_response(
        status_code=501,
        code="NOT_IMPLEMENTED",
        message="Not implemented.",
        request_id=get_request_id(request),
    )


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = get_request_id(request)
        fields = _sanitize_validation_errors(exc.errors())
        return error_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Validation failed.",
            request_id=request_id,
            fields=fields,
        )

    @app.exception_handler(StarletteHTTPException)
    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        request_id = get_request_id(request)
        detail = exc.detail
        if isinstance(detail, dict) and isinstance(detail.get("error"), dict):
            # Allow internal handlers to raise structured errors.
            err = detail["error"]
            code = str(err.get("code", _status_code_to_error(exc.status_code)[0]))
            message = str(err.get("message", _status_code_to_error(exc.status_code)[1]))
            fields = err.get("fields", {})
            if not isinstance(fields, dict):
                fields = {}
            return error_response(
                status_code=exc.status_code,
                code=code,
                message=message,
                request_id=request_id,
                fields=fields,
            )

        code, message = _status_code_to_error(exc.status_code)
        return error_response(
            status_code=exc.status_code,
            code=code,
            message=message,
            request_id=request_id,
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, _: Exception) -> JSONResponse:
        request_id = get_request_id(request)
        return error_response(
            status_code=500,
            code="INTERNAL_ERROR",
            message="Internal server error.",
            request_id=request_id,
        )
