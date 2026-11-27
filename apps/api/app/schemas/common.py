from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ErrorBody(StrictModel):
    code: str
    message: str
    fields: dict[str, Any] = Field(default_factory=dict)
    request_id: str


class ErrorResponse(StrictModel):
    error: ErrorBody


class PaginatedResponse[T](StrictModel):
    items: list[T]
    total: int
    page: int
    page_size: int


class MessageResponse(StrictModel):
    message: str
