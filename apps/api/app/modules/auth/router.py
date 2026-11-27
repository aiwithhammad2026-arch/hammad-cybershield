from fastapi import APIRouter, Request, Response

from app.core.errors import not_implemented_response
from app.schemas.auth import (
    ForgotPasswordRequest,
    LoginRequest,
    LoginResponse,
    RegisterRequest,
    RegisterResponse,
    ResetPasswordRequest,
    SessionResponse,
)
from app.schemas.common import ErrorResponse

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get(
    "/session",
    response_model=SessionResponse,
    responses={501: {"model": ErrorResponse}},
)
async def get_session(request: Request) -> Response:
    return not_implemented_response(request)


@router.post(
    "/register",
    status_code=201,
    response_model=RegisterResponse,
    responses={501: {"model": ErrorResponse}},
)
async def register(body: RegisterRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.post(
    "/login",
    response_model=LoginResponse,
    responses={501: {"model": ErrorResponse}},
)
async def login(body: LoginRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.post(
    "/logout",
    status_code=204,
    responses={501: {"model": ErrorResponse}},
)
async def logout(request: Request) -> Response:
    return not_implemented_response(request)


@router.post(
    "/forgot-password",
    status_code=202,
    responses={501: {"model": ErrorResponse}},
)
async def forgot_password(body: ForgotPasswordRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.post(
    "/reset-password",
    status_code=204,
    responses={501: {"model": ErrorResponse}},
)
async def reset_password(body: ResetPasswordRequest, request: Request) -> Response:
    return not_implemented_response(request)
