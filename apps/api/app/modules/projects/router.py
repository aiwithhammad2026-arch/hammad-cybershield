from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import error_response, get_request_id
from app.core.pagination import PaginationParams, pagination_params, validate_sort
from app.db.session import get_db
from app.modules.auth.service import AuthError
from app.modules.projects import service
from app.modules.projects.service import ServiceError
from app.schemas.common import ErrorResponse
from app.schemas.projects import (
    ProjectCreateRequest,
    ProjectDetailResponse,
    ProjectListResponse,
    ProjectResponse,
    ProjectUpdateRequest,
    ProjectVerifyRequest,
    ProjectVerifyResponse,
)

router = APIRouter(prefix="/projects", tags=["projects"])

PROJECT_SORTS = {"created_at", "-created_at", "name", "-name", "domain", "-domain"}


def get_verify_injectables() -> tuple[object | None, object | None]:
    # Test-only override point; no settings/env/API exposure.
    return None, None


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
    response_model=ProjectListResponse,
    responses={401: {"model": ErrorResponse}},
)
async def list_projects(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    verified: bool | None = Query(None),
    db: AsyncSession = Depends(get_db),
) -> ProjectListResponse | Response:
    try:
        validate_sort(pagination.sort, PROJECT_SORTS)
        data = await service.list_projects(
            db,
            request=request,
            q=pagination.q,
            verified=verified,
            sort=pagination.sort,
            page=pagination.page,
            page_size=pagination.page_size,
        )
        return ProjectListResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.post(
    "",
    status_code=201,
    response_model=ProjectResponse,
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
        409: {"model": ErrorResponse},
    },
)
async def create_project(
    body: ProjectCreateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> ProjectResponse | Response:
    try:
        data = await service.create_project(db, request=request, name=body.name, domain=body.domain)
        return ProjectResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.get(
    "/{project_id}",
    response_model=ProjectDetailResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
)
async def get_project(
    project_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> ProjectDetailResponse | Response:
    try:
        data = await service.get_project(db, request=request, project_id=project_id)
        return ProjectDetailResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.patch(
    "/{project_id}",
    response_model=ProjectResponse,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
)
async def update_project(
    project_id: str,
    body: ProjectUpdateRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> ProjectResponse | Response:
    try:
        data = await service.update_project(
            db, request=request, project_id=project_id, name=body.name
        )
        return ProjectResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.delete(
    "/{project_id}",
    status_code=204,
    responses={401: {"model": ErrorResponse}, 404: {"model": ErrorResponse}},
)
async def delete_project(
    project_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Response:
    try:
        await service.delete_project(db, request=request, project_id=project_id)
        return Response(status_code=204)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)


@router.post(
    "/{project_id}/verify",
    response_model=ProjectVerifyResponse,
    responses={
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        429: {"model": ErrorResponse},
    },
)
async def verify_project(
    project_id: str,
    body: ProjectVerifyRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    injectables: tuple[object | None, object | None] = Depends(get_verify_injectables),
) -> ProjectVerifyResponse | Response:
    try:
        resolver, transport_factory = injectables
        data = await service.verify_project(
            db,
            request=request,
            project_id=project_id,
            method=body.method,
            resolver=resolver,
            transport_factory=transport_factory,
        )
        return ProjectVerifyResponse.model_validate(data)
    except (ServiceError, AuthError) as exc:
        return _handle_error(request, exc)
