from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.errors import error_response, get_request_id
from app.db.session import get_db
from app.modules.auth import repository
from app.modules.auth.service import (
    AuthError,
    change_password,
    clear_session_cookie,
    require_current_session,
)
from app.modules.me.service import DeleteMeError, ServiceError, update_me
from app.modules.me.service import delete_me as delete_me_account
from app.schemas.common import ErrorResponse
from app.schemas.me import (
    ChangePasswordRequest,
    DeleteMeRequest,
    MeResponse,
    MeUpdateRequest,
    SessionItem,
    SessionListResponse,
)

router = APIRouter(prefix="/me", tags=["me"])


@router.get("", response_model=MeResponse, responses={401: {"model": ErrorResponse}})
async def get_me(request: Request, db: AsyncSession = Depends(get_db)) -> MeResponse | Response:
    try:
        session = await require_current_session(db, request)
    except AuthError as exc:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
    user = session.user
    return MeResponse(
        id=user.id,
        email=user.email,
        name=user.name,
        theme=user.theme,
        notify_scan=bool(user.notify_scan),
        notify_findings=bool(user.notify_findings),
    )


@router.patch(
    "",
    response_model=MeResponse,
    responses={
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
    },
)
async def patch_me(
    body: MeUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> MeResponse | Response:
    try:
        data = await update_me(
            db,
            request=request,
            name=body.name,
            theme=body.theme,
            notify_scan=body.notify_scan,
            notify_findings=body.notify_findings,
        )
        return MeResponse.model_validate(data)
    except AuthError as exc:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
    except ServiceError as exc:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )


@router.delete(
    "",
    status_code=204,
    responses={
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "password": {
                                "type": "string",
                                "minLength": 12,
                                "maxLength": 128,
                                "title": "Password",
                            }
                        },
                        "required": ["password"],
                        "additionalProperties": False,
                        "title": "DeleteMeRequest",
                    }
                }
            },
        }
    },
)
async def delete_me(
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    # Check auth before body validation so signed-out returns 401 (not 422)
    # even with bad/missing body.
    try:
        await require_current_session(db, request)
    except AuthError as exc:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )

    try:
        raw = await request.json()
        body = DeleteMeRequest.model_validate(raw)
    except Exception:
        return error_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Invalid request body.",
            request_id=get_request_id(request),
        )

    try:
        await delete_me_account(db, request=request, password=body.password)
    except AuthError as exc:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
    except DeleteMeError as exc:
        resp = error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
        if exc.retry_after is not None:
            resp.headers["Retry-After"] = str(exc.retry_after)
        return resp

    response = Response(status_code=204)
    clear_session_cookie(response, settings, request)
    # No CSRF cookie exists in this app (CSRF is a session-stored header token).
    return response


@router.post(
    "/password",
    status_code=204,
    responses={
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
)
async def change_password_endpoint(
    body: ChangePasswordRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> Response:
    try:
        await change_password(
            db,
            request=request,
            current_password=body.current_password,
            new_password=body.new_password,
        )
    except AuthError as exc:
        resp = error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
        if exc.retry_after is not None:
            resp.headers["Retry-After"] = str(exc.retry_after)
        return resp
    return Response(status_code=204)


@router.get(
    "/sessions",
    response_model=SessionListResponse,
    responses={401: {"model": ErrorResponse}},
)
async def list_sessions(
    request: Request, db: AsyncSession = Depends(get_db)
) -> SessionListResponse | Response:
    try:
        current = await require_current_session(db, request)
    except AuthError as exc:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
    sessions = await repository.list_sessions_for_user(db, current.user_id)
    return SessionListResponse(
        items=[
            SessionItem(
                id=s.id,
                user_agent=s.user_agent,
                created_at=s.created_at,
                last_seen_at=s.last_seen_at,
                expires_at=s.expires_at,
                current=s.id == current.id,
            )
            for s in sessions
        ]
    )


@router.delete(
    "/sessions/{session_id}",
    status_code=204,
    responses={
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
    },
)
async def delete_session(
    session_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    try:
        current = await require_current_session(db, request)
    except AuthError as exc:
        return error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
    # Ownership check: A cannot see or delete B's session (404).
    sessions = await repository.list_sessions_for_user(db, current.user_id)
    target = next((s for s in sessions if s.id == session_id), None)
    if target is None:
        return error_response(
            status_code=404,
            code="NOT_FOUND",
            message="Not found.",
            request_id=get_request_id(request),
        )
    revoked_current = target.id == current.id
    await repository.delete_session_by_id(db, session_id)
    await repository.create_audit_log(
        db,
        user_id=current.user_id,
        action="session_revoked",
        target=session_id,
        ip=request.client.host if request.client else "unknown",
    )
    await db.commit()
    response = Response(status_code=204)
    if revoked_current:
        clear_session_cookie(response, settings, request)
    return response
