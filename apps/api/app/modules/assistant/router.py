from fastapi import APIRouter, Query, Request, Response

from app.core.errors import not_implemented_response
from app.schemas.assistant import (
    AssistantMessageCreateRequest,
    AssistantMessageListResponse,
    AssistantMessageResponse,
    AssistantStatusResponse,
)
from app.schemas.common import ErrorResponse

router = APIRouter(prefix="/assistant", tags=["assistant"])


@router.get(
    "/status",
    response_model=AssistantStatusResponse,
    responses={501: {"model": ErrorResponse}},
)
async def get_assistant_status(request: Request) -> Response:
    return not_implemented_response(request)


@router.get(
    "/messages",
    response_model=AssistantMessageListResponse,
    responses={501: {"model": ErrorResponse}},
)
async def list_assistant_messages(
    request: Request,
    finding_id: str | None = Query(None),
) -> Response:
    return not_implemented_response(request)


@router.post(
    "/messages",
    status_code=201,
    response_model=AssistantMessageResponse,
    responses={501: {"model": ErrorResponse}},
)
async def create_assistant_message(
    body: AssistantMessageCreateRequest, request: Request
) -> Response:
    return not_implemented_response(request)
