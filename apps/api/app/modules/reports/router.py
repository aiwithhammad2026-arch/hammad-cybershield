from fastapi import APIRouter, Depends, Query, Request, Response

from app.core.errors import not_implemented_response
from app.core.pagination import PaginationParams, pagination_params, validate_sort
from app.schemas.common import ErrorResponse
from app.schemas.reports import (
    ReportCreateRequest,
    ReportDetailResponse,
    ReportListResponse,
    ReportResponse,
)

router = APIRouter(prefix="/reports", tags=["reports"])

REPORT_SORTS = {"created_at", "-created_at"}


@router.get("", response_model=ReportListResponse, responses={501: {"model": ErrorResponse}})
async def list_reports(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    project_id: str | None = Query(None),
) -> Response:
    validate_sort(pagination.sort, REPORT_SORTS)
    return not_implemented_response(request)


@router.post(
    "",
    status_code=201,
    response_model=ReportResponse,
    responses={501: {"model": ErrorResponse}},
)
async def create_report(body: ReportCreateRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.get(
    "/{report_id}",
    response_model=ReportDetailResponse,
    responses={501: {"model": ErrorResponse}},
)
async def get_report(report_id: str, request: Request) -> Response:
    return not_implemented_response(request)


@router.get(
    "/{report_id}/download",
    responses={
        200: {"content": {"application/pdf": {"schema": {"type": "string", "format": "binary"}}}},
        501: {"model": ErrorResponse},
    },
)
async def download_report(report_id: str, request: Request) -> Response:
    return not_implemented_response(request)


@router.delete("/{report_id}", status_code=204, responses={501: {"model": ErrorResponse}})
async def delete_report(report_id: str, request: Request) -> Response:
    return not_implemented_response(request)
