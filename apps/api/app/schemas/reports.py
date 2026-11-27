from pydantic import Field

from app.schemas.common import PaginatedResponse, StrictModel


class ReportCreateRequest(StrictModel):
    scan_id: str = Field(min_length=1)


class ReportResponse(StrictModel):
    id: str
    scan_id: str
    file_name: str
    created_at: str


class ReportDetailResponse(ReportResponse):
    snapshot: dict[str, object] | None = None


class ReportListResponse(PaginatedResponse[ReportResponse]):
    pass
