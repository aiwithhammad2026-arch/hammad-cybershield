from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import error_response, get_request_id
from app.core.pagination import PaginationParams, pagination_params, validate_sort
from app.db.session import get_db
from app.modules.auth.service import AuthError
from app.modules.findings import service
from app.modules.findings.service import ServiceError
from app.scanner.checks import ALL_CHECK_IDS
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
    "first_seen_at",
    "-first_seen_at",
}
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}
ALLOWED_STATUSES = {"open", "resolved", "false_positive", "accepted_risk"}
ALLOWED_CATEGORIES = {"tls", "headers", "cookies", "disclosure"}
ALLOWED_CHECK_IDS = set(ALL_CHECK_IDS)


def _handle_error(request: Request, exc: ServiceError | AuthError) -> Response:
    return error_response(
        status_code=exc.status_code,
        code=exc.code,
        message=exc.message,
        request_id=get_request_id(request),
    )


@router.get(
    "",
    response_model=FindingListResponse,
    responses={401: {"model": ErrorResponse}, 422: {"model": ErrorResponse}},
)
async def list_findings(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    severity: str | None = Query(None),
    category: str | None = Query(None),
    status: str | None = Query(None),
    project_id: str | None = Query(None),
    check_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
) -> FindingListResponse | Response:
    try:
        validate_sort(pagination.sort, FINDING_SORTS)
        if severity is not None and severity not in ALLOWED_SEVERITIES:
            raise ServiceError(422, "VALIDATION_ERROR", "Invalid severity filter.")
        if category is not None and category not in ALLOWED_CATEGORIES:
            raise ServiceError(422, "VALIDATION_ERROR", "Invalid category filter.")
        if status is not None and status not in ALLOWED_STATUSES:
            raise ServiceError(422, "VALIDATION_ERROR", "Invalid status filter.")
        if check_id is not None and check_id not in ALLOWED_CHECK_IDS:
            raise ServiceError(422, "VALIDATION_ERROR", "Invalid check_id filter.")
        data = await service.list_findings(
            db,
            request=request,
            project_id=project_id,
            severity=severity,
            status=status,
            category=category,
            check_id=check_id,
            sort=pagination.sort or "-last_seen_at",
            page=pagination.page,
            page_size=pagination.page_size,
        )
        return FindingListResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.get(
    "/{finding_id}",
    response_model=FindingDetailResponse,
    responses={
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
    },
)
async def get_finding(
    finding_id: str, request: Request, db: AsyncSession = Depends(get_db)
) -> FindingDetailResponse | Response:
    try:
        data = await service.get_finding(db, request=request, finding_id=finding_id)
        return FindingDetailResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.patch(
    "/{finding_id}",
    response_model=FindingDetailResponse,
    responses={
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
    },
)
async def update_finding(
    finding_id: str,
    body: FindingUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> FindingDetailResponse | Response:
    try:
        data = await service.update_finding_status(
            db,
            request=request,
            finding_id=finding_id,
            status=body.status,
            reason=body.reason,
        )
        return FindingDetailResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)
