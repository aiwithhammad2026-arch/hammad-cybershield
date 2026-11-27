from pydantic import Field

from app.schemas.common import StrictModel


class AssistantStatusResponse(StrictModel):
    provider: str
    available: bool


class AssistantMessageResponse(StrictModel):
    id: str
    finding_id: str
    role: str
    content: str
    created_at: str


class AssistantMessageListResponse(StrictModel):
    items: list[AssistantMessageResponse]


class AssistantMessageCreateRequest(StrictModel):
    finding_id: str = Field(min_length=1)
    content: str = Field(min_length=1, max_length=1000)
