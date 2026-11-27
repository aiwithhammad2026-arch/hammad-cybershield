from fastapi import APIRouter, Query, Request, Response

from app.core.errors import not_implemented_response
from app.schemas.common import ErrorResponse
from app.schemas.notifications import (
    NotificationListResponse,
    NotificationResponse,
    NotificationUpdateRequest,
)

router = APIRouter(prefix="/notifications", tags=["notifications"])


@router.get(
    "",
    response_model=NotificationListResponse,
    responses={501: {"model": ErrorResponse}},
)
async def list_notifications(
    request: Request,
    unread: bool | None = Query(None),
) -> Response:
    return not_implemented_response(request)


@router.patch(
    "/{notification_id}",
    response_model=NotificationResponse,
    responses={501: {"model": ErrorResponse}},
)
async def update_notification(
    notification_id: str, body: NotificationUpdateRequest, request: Request
) -> Response:
    return not_implemented_response(request)


@router.post("/read-all", status_code=204, responses={501: {"model": ErrorResponse}})
async def read_all_notifications(request: Request) -> Response:
    return not_implemented_response(request)


@router.delete("", status_code=204, responses={501: {"model": ErrorResponse}})
async def clear_notifications(request: Request) -> Response:
    return not_implemented_response(request)
