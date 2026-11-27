from fastapi import APIRouter, Depends, Query, Request, Response

from app.core.errors import not_implemented_response
from app.core.pagination import PaginationParams, pagination_params, validate_sort
from app.schemas.common import ErrorResponse
from app.schemas.scans import ScanCreateRequest, ScanDetailResponse, ScanListResponse, ScanResponse

router = APIRouter(prefix="/scans", tags=["scans"])

SCAN_SORTS = {"created_at", "-created_at", "status", "-status"}


@router.get("", response_model=ScanListResponse, responses={501: {"model": ErrorResponse}})
async def list_scans(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    project_id: str | None = Query(None),
    status: str | None = Query(None),
) -> Response:
    validate_sort(pagination.sort, SCAN_SORTS)
    return not_implemented_response(request)


@router.post(
    "",
    status_code=202,
    response_model=ScanResponse,
    responses={501: {"model": ErrorResponse}},
)
async def create_scan(body: ScanCreateRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.get(
    "/{scan_id}",
    response_model=ScanDetailResponse,
    responses={501: {"model": ErrorResponse}},
)
async def get_scan(scan_id: str, request: Request) -> Response:
    return not_implemented_response(request)


@router.post(
    "/{scan_id}/cancel",
    status_code=202,
    response_model=ScanResponse,
    responses={501: {"model": ErrorResponse}},
)
async def cancel_scan(scan_id: str, request: Request) -> Response:
    return not_implemented_response(request)
