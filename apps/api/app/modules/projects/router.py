from fastapi import APIRouter, Depends, Query, Request, Response

from app.core.errors import not_implemented_response
from app.core.pagination import PaginationParams, pagination_params, validate_sort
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


@router.get("", response_model=ProjectListResponse, responses={501: {"model": ErrorResponse}})
async def list_projects(
    request: Request,
    pagination: PaginationParams = Depends(pagination_params),
    verified: bool | None = Query(None),
) -> Response:
    validate_sort(pagination.sort, PROJECT_SORTS)
    return not_implemented_response(request)


@router.post(
    "",
    status_code=201,
    response_model=ProjectResponse,
    responses={501: {"model": ErrorResponse}},
)
async def create_project(body: ProjectCreateRequest, request: Request) -> Response:
    return not_implemented_response(request)


@router.get(
    "/{project_id}",
    response_model=ProjectDetailResponse,
    responses={501: {"model": ErrorResponse}},
)
async def get_project(project_id: str, request: Request) -> Response:
    return not_implemented_response(request)


@router.patch(
    "/{project_id}",
    response_model=ProjectResponse,
    responses={501: {"model": ErrorResponse}},
)
async def update_project(
    project_id: str, body: ProjectUpdateRequest, request: Request
) -> Response:
    return not_implemented_response(request)


@router.delete("/{project_id}", status_code=204, responses={501: {"model": ErrorResponse}})
async def delete_project(project_id: str, request: Request) -> Response:
    return not_implemented_response(request)


@router.post(
    "/{project_id}/verify",
    response_model=ProjectVerifyResponse,
    responses={501: {"model": ErrorResponse}},
)
async def verify_project(
    project_id: str, body: ProjectVerifyRequest, request: Request
) -> Response:
    return not_implemented_response(request)
