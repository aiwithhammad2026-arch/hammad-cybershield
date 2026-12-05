from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import error_response, get_request_id
from app.core.pagination import PaginationParams, pagination_params, validate_sort
from app.db.session import get_db
from app.modules.auth.service import AuthError
from app.modules.reports import service
from app.modules.reports.service import ServiceError
from app.schemas.common import ErrorResponse
from app.schemas.reports import (
    ReportCreateRequest,
    ReportDetailResponse,
    ReportListResponse,
    ReportResponse,
)

router = APIRouter(prefix="/reports", tags=["reports"])

REPORT_SORTS = {"created_at", "-created_at"}


def _err(request: Request, exc: ServiceError | AuthError) -> Response:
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
    response_model=ReportListResponse,
    responses={401: {"model": ErrorResponse}, 422: {"model": ErrorResponse}},
)
async def list_reports(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    project_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
) -> ReportListResponse | Response:
    try:
        validate_sort(pagination.sort, REPORT_SORTS)
    except HTTPException:
        return error_response(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Invalid sort.",
            request_id=get_request_id(request),
        )
    try:
        data = await service.list_reports(
            db,
            request=request,
            project_id=project_id,
            sort=pagination.sort,
            page=pagination.page,
            page_size=pagination.page_size,
        )
        return ReportListResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)


@router.post(
    "",
    status_code=201,
    response_model=ReportResponse,
    responses={
        401: {"model": ErrorResponse},
        403: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
)
async def create_report(
    body: ReportCreateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> ReportResponse | Response:
    try:
        data = await service.create_report(db, request=request, scan_id=body.scan_id)
        return ReportResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)


@router.get(
    "/{report_id}",
    response_model=ReportDetailResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
)
async def get_report(
    report_id: str, request: Request, db: AsyncSession = Depends(get_db)
) -> ReportDetailResponse | Response:
    try:
        data = await service.get_report(db, request=request, report_id=report_id)
        return ReportDetailResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)


@router.get(
    "/{report_id}/download",
    responses={
        200: {"content": {"application/pdf": {"schema": {"type": "string", "format": "binary"}}}},
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
    },
)
async def download_report(
    report_id: str, request: Request, db: AsyncSession = Depends(get_db)
) -> Response:
    try:
        path, file_name = await service.get_report_file(db, request=request, report_id=report_id)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)
    # file_name is server-generated and validated; still use a fixed fallback.
    safe_name = file_name if file_name.endswith(".pdf") else "report.pdf"
    return FileResponse(
        path=path,
        media_type="application/pdf",
        filename=safe_name,
        content_disposition_type="attachment",
        headers={
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.delete(
    "/{report_id}",
    status_code=204,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
)
async def delete_report(
    report_id: str, request: Request, db: AsyncSession = Depends(get_db)
) -> Response:
    try:
        await service.delete_report(db, request=request, report_id=report_id)
    except (ServiceError, AuthError) as exc:
        return _err(request, exc)
    return Response(status_code=204)
