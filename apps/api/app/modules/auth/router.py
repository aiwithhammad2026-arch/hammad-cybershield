from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.errors import error_response, get_request_id
from app.db.session import get_db
from app.modules.auth import service
from app.modules.auth.service import AuthError
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    LoginResponse,
    RegisterRequest,
    RegisterResponse,
    ResetPasswordRequest,
    SessionResponse,
    UserPublic,
)
from app.schemas.common import ErrorResponse

router = APIRouter(prefix="/auth", tags=["auth"])


def _user_public(user) -> UserPublic:  # type: ignore[no-untyped-def]
    return UserPublic(id=user.id, email=user.email, name=user.name)


@router.get(
    "/session",
    response_model=SessionResponse,
    responses={401: {"model": ErrorResponse}, 403: {"model": ErrorResponse}},
)
async def get_session(
    request: Request,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> SessionResponse | Response:
    session = await service.get_current_session(db, request)
    reg_open = await service.registration_open(db, settings)
    if session is None or session.user is None:
        return SessionResponse(
            user=None,
            csrf_token="",
            registration_open=reg_open,
            email_enabled=settings.email_enabled,
        )
    return SessionResponse(
        user=_user_public(session.user),
        csrf_token=session.csrf_token,
        registration_open=reg_open,
        email_enabled=settings.email_enabled,
    )


@router.post(
    "/register",
    status_code=201,
    response_model=RegisterResponse,
    responses={
        400: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
)
async def register(
    body: RegisterRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> RegisterResponse | Response:
    try:
        user, raw_session = await service.register_user(
            db,
            request=request,
            settings=settings,
            name=body.name,
            email=body.email,
            password=body.password,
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
    service.set_session_cookie(response, raw_session, settings, request)
    return RegisterResponse(user=_user_public(user))


@router.post(
    "/login",
    response_model=LoginResponse,
    responses={
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
)
async def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LoginResponse | Response:
    try:
        user, raw_session = await service.login_user(
            db, request=request, settings=settings, email=body.email, password=body.password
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
    service.set_session_cookie(response, raw_session, settings, request)
    return LoginResponse(user=_user_public(user))


@router.post(
    "/logout",
    status_code=204,
    responses={403: {"model": ErrorResponse}},
)
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    await service.logout_user(db, request=request)
    service.clear_session_cookie(response, settings, request)
    response.status_code = 204
    return response


@router.post(
    "/forgot-password",
    status_code=202,
    responses={
        403: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
        503: {"model": ErrorResponse},
    },
)
async def forgot_password(
    body: ForgotPasswordRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Response:
    if not settings.email_enabled:
        return error_response(
            status_code=503,
            code="EMAIL_NOT_CONFIGURED",
            message="Email is not configured.",
            request_id=get_request_id(request),
        )
    try:
        reset = await service.request_password_reset(
            db, request=request, settings=settings, email=body.email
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
    if reset is not None:
        raw_token, stored_email = reset
        reset_link = service.build_reset_link(settings, raw_token)
        background_tasks.add_task(
            service.send_reset_email, settings, email=stored_email, reset_link=reset_link
        )
    return Response(status_code=202)


@router.post(
    "/reset-password",
    status_code=204,
    responses={
        400: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
    },
)
async def reset_password(
    body: ResetPasswordRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Response:
    try:
        await service.reset_password(db, request=request, token=body.token, password=body.password)
    except AuthError as exc:
        resp = error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            request_id=get_request_id(request),
        )
        return resp
    return Response(status_code=204)
