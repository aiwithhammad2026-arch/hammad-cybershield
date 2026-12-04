from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import error_response, get_request_id
from app.core.pagination import PaginationParams, pagination_params, validate_sort
from app.db.session import get_db
from app.modules.auth.service import AuthError
from app.modules.scans import service
from app.modules.scans.service import ServiceError
from app.schemas.common import ErrorResponse
from app.schemas.scans import ScanCreateRequest, ScanDetailResponse, ScanListResponse, ScanResponse

router = APIRouter(prefix="/scans", tags=["scans"])

SCAN_SORTS = {"created_at", "-created_at", "status", "-status"}
SCAN_STATUSES = {"queued", "running", "completed", "failed", "cancelled"}


def _handle_error(request: Request, exc: ServiceError | AuthError) -> Response:
    resp = error_response(
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        request_id=get_request_id(request),
    )
    retry_after = getattr(exc, "retry_after", None)
    if retry_after is not None:
        resp.headers["Retry-After"] = str(retry_after)
    return resp


@router.get(
    "",
    response_model=ScanListResponse,
    responses={401: {"model": ErrorResponse}, 422: {"model": ErrorResponse}},
)
async def list_scans(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    project_id: str | None = Query(None),
    status: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
) -> ScanListResponse | Response:
    try:
        validate_sort(pagination.sort, SCAN_SORTS)
        if status is not None and status not in SCAN_STATUSES:
            raise ServiceError(422, "VALIDATION_ERROR", "Invalid status filter.")
        data = await service.list_scans(
            db,
            request=request,
            project_id=project_id,
            status=status,
            sort=pagination.sort,
            page=pagination.page,
            page_size=pagination.page_size,
        )
        return ScanListResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.post(
    "",
    status_code=202,
    response_model=ScanResponse,
    responses={
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
)
async def create_scan(
    body: ScanCreateRequest, request: Request, db: AsyncSession = Depends(get_db)
) -> ScanResponse | Response:
    try:
        data = await service.create_scan(
            db,
            request=request,
            project_id=body.project_id,
            path=body.path,
            authorized=body.authorized,
        )
        return ScanResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
)
async def get_scan(
    scan_id: str, request: Request, db: AsyncSession = Depends(get_db)
) -> ScanDetailResponse | Response:
    try:
        data = await service.get_scan(db, request=request, scan_id=scan_id)
        return ScanDetailResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.post(
    "/{scan_id}/cancel",
    status_code=202,
    response_model=ScanResponse,
    responses={
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
    },
)
async def cancel_scan(
    scan_id: str, request: Request, db: AsyncSession = Depends(get_db)
) -> ScanResponse | Response:
    try:
        data = await service.cancel_scan(db, request=request, scan_id=scan_id)
        return ScanResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)
