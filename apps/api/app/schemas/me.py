from pydantic import Field, StrictBool, field_validator

from app.core.validation import validate_person_name
from app.schemas.common import StrictModel


class MeResponse(StrictModel):
    id: str
    email: str
    name: str
    theme: str
    notify_scan: bool
    notify_findings: bool


class MeUpdateRequest(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=100)
    theme: str | None = Field(default=None, pattern="^(dark|light|system)$")
    notify_scan: StrictBool | None = None
    notify_findings: StrictBool | None = None

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_person_name(value)


class DeleteMeRequest(StrictModel):
    password: str = Field(min_length=12, max_length=128)


class ChangePasswordRequest(StrictModel):
    current_password: str = Field(min_length=12, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


class SessionItem(StrictModel):
    id: str
    user_agent: str | None
    created_at: str
    last_seen_at: str
    expires_at: str
    current: bool = False


class SessionListResponse(StrictModel):
    items: list[SessionItem]
