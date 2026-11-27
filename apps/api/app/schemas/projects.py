from pydantic import Field

from app.schemas.common import PaginatedResponse, StrictModel


class ProjectCreateRequest(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    domain: str = Field(min_length=1, max_length=255)


class ProjectUpdateRequest(StrictModel):
    name: str = Field(min_length=1, max_length=100)


class ProjectVerifyRequest(StrictModel):
    method: str = Field(pattern="^(dns|file)$")


class ProjectResponse(StrictModel):
    id: str
    name: str
    domain: str
    verification_token: str | None = None
    verified_at: str | None = None
    created_at: str
    last_scan_at: str | None = None
    risk: str | None = None


class ProjectDetailResponse(StrictModel):
    project: ProjectResponse
    trend: list[dict[str, object]]


class ProjectListResponse(PaginatedResponse[ProjectResponse]):
    pass


class ProjectVerifyResponse(StrictModel):
    verified: bool
    method: str
    message: str | None = None
