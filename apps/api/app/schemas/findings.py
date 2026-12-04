from pydantic import Field

from app.schemas.common import PaginatedResponse, StrictModel


class FindingResponse(StrictModel):
    id: str
    project_id: str
    check_id: str
    endpoint: str
    subject: str
    category: str
    severity: str
    confidence: str
    status: str
    status_reason: str | None = None
    first_seen_at: str
    last_seen_at: str


class FindingOccurrenceResponse(StrictModel):
    scan_id: str
    scan_created_at: str | None = None
    scan_path: str | None = None
    evidence: str


class FindingDetailResponse(FindingResponse):
    evidence: str | None = None
    remediation: str | None = None
    occurrences: list[FindingOccurrenceResponse] = Field(default_factory=list)


class FindingUpdateRequest(StrictModel):
    status: str = Field(pattern="^(open|resolved|false_positive|accepted_risk)$")
    reason: str | None = Field(default=None, max_length=500)


class FindingListResponse(PaginatedResponse[FindingResponse]):
    pass
