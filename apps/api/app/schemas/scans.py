import unicodedata

from pydantic import Field, field_validator

from app.schemas.common import PaginatedResponse, StrictModel

_DISALLOWED_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}


def validate_scan_path(value: str) -> str:
    if not value.startswith("/"):
        raise ValueError("Path must start with '/'.")
    if len(value) > 512:
        raise ValueError("Path must be at most 512 characters.")
    if "%00" in value.lower():
        raise ValueError("Path must not contain null encoding.")
    if any(ch.isspace() or unicodedata.category(ch) in _DISALLOWED_CATEGORIES for ch in value):
        raise ValueError("Path must not contain control or invisible characters.")
    if value.startswith("//"):
        raise ValueError("Path must not start with '//'.")
    if "\\" in value:
        raise ValueError("Path must not contain backslashes.")
    if "://" in value or "?" in value or "#" in value:
        raise ValueError("Path must not contain scheme, host, query, or fragment.")
    if "//" in value:
        raise ValueError("Path must not contain '//'.")
    return value


class ScanCreateRequest(StrictModel):
    project_id: str = Field(min_length=1)
    path: str = Field(default="/", min_length=1, max_length=512)
    authorized: bool

    @field_validator("path")
    @classmethod
    def check_path(cls, value: str) -> str:
        return validate_scan_path(value)

    @field_validator("authorized")
    @classmethod
    def check_authorized(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("authorized must be true.")
        return value


class ScanResponse(StrictModel):
    id: str
    project_id: str
    path: str
    status: str
    progress: int
    cancel_requested: bool
    authorized_at: str | None = None
    error_code: str | None = None
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None
    heartbeat_at: str | None = None


class ScanCheckResponse(StrictModel):
    check_id: str
    outcome: str


class ScanFindingResponse(StrictModel):
    id: str
    project_id: str
    check_id: str
    endpoint: str
    subject: str
    category: str
    severity: str
    confidence: str
    status: str
    first_seen_at: str
    last_seen_at: str
    evidence: str
    remediation: str | None = None


class ScanDetailResponse(ScanResponse):
    checks: list[ScanCheckResponse] = Field(default_factory=list)
    findings: list[ScanFindingResponse] = Field(default_factory=list)


class ScanListResponse(PaginatedResponse[ScanResponse]):
    pass
