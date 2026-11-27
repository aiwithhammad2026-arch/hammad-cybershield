from fastapi import APIRouter, Depends, Query, Request, Response

from app.core.errors import not_implemented_response
from app.core.pagination import PaginationParams, pagination_params, validate_sort
from app.schemas.common import ErrorResponse
from app.schemas.findings import (
    FindingDetailResponse,
    FindingListResponse,
    FindingResponse,
    FindingUpdateRequest,
)

router = APIRouter(prefix="/findings", tags=["findings"])

FINDING_SORTS = {
    "severity",
    "-severity",
    "last_seen_at",
    "-last_seen_at",
    "created_at",
    "-created_at",
}


@router.get("", response_model=FindingListResponse, responses={501: {"model": ErrorResponse}})
async def list_findings(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    severity: str | None = Query(None),
    category: str | None = Query(None),
    status: str | None = Query(None),
    project_id: str | None = Query(None),
) -> Response:
    validate_sort(pagination.sort, FINDING_SORTS)
    return not_implemented_response(request)


@router.get(
    "/{finding_id}",
    response_model=FindingDetailResponse,
    responses={501: {"model": ErrorResponse}},
)
async def get_finding(finding_id: str, request: Request) -> Response:
    return not_implemented_response(request)


@router.patch(
    "/{finding_id}",
    response_model=FindingResponse,
    responses={501: {"model": ErrorResponse}},
)
async def update_finding(
    finding_id: str, body: FindingUpdateRequest, request: Request
) -> Response:
    return not_implemented_response(request)
