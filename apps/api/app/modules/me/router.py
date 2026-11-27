from fastapi import APIRouter, Request, Response

from app.core.errors import not_implemented_response
from app.schemas.common import ErrorResponse
from app.schemas.me import (
    ChangePasswordRequest,
    DeleteMeRequest,
    MeResponse,
    MeUpdateRequest,
    SessionListResponse,
)

router = APIRouter(prefix="/me", tags=["me"])


@router.get("", response_model=MeResponse, responses={501: {"model": ErrorResponse}})
async def get_me(request: Request) -> Response:
    return not_implemented_response(request)


@router.patch("", response_model=MeResponse, responses={501: {"model": ErrorResponse}})
async def update_me(body: MeUpdateRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.delete("", status_code=204, responses={501: {"model": ErrorResponse}})
async def delete_me(body: DeleteMeRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.post("/password", status_code=204, responses={501: {"model": ErrorResponse}})
async def change_password(body: ChangePasswordRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.get(
    "/sessions",
    response_model=SessionListResponse,
    responses={501: {"model": ErrorResponse}},
)
async def list_sessions(request: Request) -> Response:
    return not_implemented_response(request)


@router.delete("/sessions/{session_id}", status_code=204, responses={501: {"model": ErrorResponse}})
async def delete_session(session_id: str, request: Request) -> Response:
    return not_implemented_response(request)
