from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import error_response, get_request_id
from app.core.pagination import PaginationParams, pagination_params
from app.db.session import get_db
from app.modules.auth.service import AuthError
from app.modules.notifications import service
from app.modules.notifications.service import ServiceError
from app.schemas.common import ErrorResponse
from app.schemas.notifications import (
    NotificationListResponse,
    NotificationResponse,
    NotificationUpdateRequest,
    UnreadCountResponse,
)

router = APIRouter(prefix="/notifications", tags=["notifications"])


def _err(request: Request, exc: ServiceError | AuthError) -> Response:
    return error_response(
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        request_id=get_request_id(request),
    )


@router.get(
    "",
    response_model=NotificationListResponse,
    responses={401: {"model": ErrorResponse}, 422: {"model": ErrorResponse}},
)
async def list_notifications(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    unread_only: bool = Query(False),
    db: AsyncSession = Depends(get_db),
) -> NotificationListResponse | Response:
    try:
        data = await service.list_notifications(
            db,
            request=request,
            unread_only=unread_only,
            page=pagination.page,
            page_size=pagination.page_size,
        )
        return NotificationListResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)


@router.get(
    "/unread-count",
    response_model=UnreadCountResponse,
    responses={401: {"model": ErrorResponse}},
)
async def get_unread_count(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> UnreadCountResponse | Response:
    try:
        data = await service.get_unread_count(db, request=request)
        return UnreadCountResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)


@router.patch(
    "/{notification_id}/read",
    response_model=NotificationResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
)
async def mark_notification_read(
    notification_id: str,
    body: NotificationUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> NotificationResponse | Response:
    try:
        data = await service.mark_read(
            db, request=request, notification_id=notification_id, read=body.read
        )
        return NotificationResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)


@router.post(
    "/read-all",
    status_code=204,
    responses={401: {"model": ErrorResponse}},
)
async def read_all_notifications(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Response:
    try:
        await service.mark_all_read(db, request=request)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)
    return Response(status_code=204)


@router.delete("", status_code=204, responses={501: {"model": ErrorResponse}})
async def clear_notifications(request: Request) -> Response:
    from app.core.errors import not_implemented_response

    return not_implemented_response(request)
